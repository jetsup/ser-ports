package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	qrcode "github.com/skip2/go-qrcode"
)

// ---- sign in ----------------------------------------------------------

func (a *App) loginForm(w http.ResponseWriter, r *http.Request) {
	a.render(w, r, http.StatusOK, "login", page{})
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	username := strings.ToLower(strings.TrimSpace(r.PostFormValue("username")))
	password := r.PostFormValue("password")
	key := "login|" + clientIP(r) + "|" + username
	if !a.limit.attempt(key) {
		a.render(w, r, http.StatusTooManyRequests, "login", page{Error: "Too many attempts. Try again in 15 minutes."})
		return
	}
	var (
		id             int64
		hash           string
		disabled, totp bool
	)
	err := a.db.QueryRow(r.Context(), `SELECT id, password_hash, disabled, totp_enabled FROM users WHERE username = $1`, username).
		Scan(&id, &hash, &disabled, &totp)
	if errors.Is(err, pgx.ErrNoRows) {
		hash, disabled = string(dummyHash), true
	} else if err != nil {
		a.serverError(w, r, nil, err)
		return
	}
	if !passwordMatches(hash, password) || disabled {
		a.render(w, r, http.StatusUnauthorized, "login", page{Error: "Wrong username or password."})
		return
	}
	if err := a.newSession(r.Context(), w, id, totp); err != nil {
		a.serverError(w, r, nil, err)
		return
	}
	a.limit.reset(key)
	if totp {
		http.Redirect(w, r, "/login/code", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *App) codeForm(w http.ResponseWriter, r *http.Request) {
	if u, pending, _ := a.session(r); u == nil || !pending {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	a.render(w, r, http.StatusOK, "code", page{})
}

func (a *App) code(w http.ResponseWriter, r *http.Request) {
	u, pending, err := a.session(r)
	if err != nil {
		a.serverError(w, r, nil, err)
		return
	}
	if u == nil || !pending {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	// keyed by user only, so guessing cannot be spread over many addresses
	key := fmt.Sprintf("code|%d", u.ID)
	if !a.limit.attempt(key) {
		a.render(w, r, http.StatusTooManyRequests, "code", page{Error: "Too many attempts. Try again in 15 minutes."})
		return
	}
	ok, err := a.useSecondFactor(r, u.ID, r.PostFormValue("code"))
	if err != nil {
		a.serverError(w, r, nil, err)
		return
	}
	if !ok {
		a.render(w, r, http.StatusUnauthorized, "code", page{Error: "That code is not valid."})
		return
	}
	a.limit.reset(key)
	c, _ := r.Cookie(cookieName)
	a.db.Exec(r.Context(), `DELETE FROM sessions WHERE token_hash = $1`, tokenHash(c.Value))
	if err := a.newSession(r.Context(), w, u.ID, false); err != nil {
		a.serverError(w, r, nil, err)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// useSecondFactor accepts an authenticator code or a one-time recovery code.
func (a *App) useSecondFactor(r *http.Request, userID int64, code string) (bool, error) {
	var box []byte
	var last int64
	err := a.db.QueryRow(r.Context(), `SELECT totp_secret, totp_last_step FROM users WHERE id = $1`, userID).Scan(&box, &last)
	if err != nil {
		return false, err
	}
	secret, err := unseal(a.cfg.SecretKey, box)
	if err != nil {
		log.Printf("cannot decrypt a 2FA secret; did APP_SECRET change?")
	} else if step, ok := verifyTOTP(secret, code, last, time.Now()); ok {
		tag, err := a.db.Exec(r.Context(), `UPDATE users SET totp_last_step = $2 WHERE id = $1 AND totp_last_step < $2`, userID, step)
		return err == nil && tag.RowsAffected() == 1, err
	}
	tag, err := a.db.Exec(r.Context(), `DELETE FROM recovery_codes WHERE user_id = $1 AND code_hash = $2`, userID, recoveryHash(code))
	return err == nil && tag.RowsAffected() == 1, err
}

func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		a.db.Exec(r.Context(), `DELETE FROM sessions WHERE token_hash = $1`, tokenHash(c.Value))
	}
	a.setCookie(w, "", 0)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---- ports ------------------------------------------------------------

func (a *App) portsPage(w http.ResponseWriter, r *http.Request, u *User) {
	a.render(w, r, http.StatusOK, "ports", page{User: u, Active: "ports"})
}

func (a *App) portsAPI(w http.ResponseWriter, r *http.Request, u *User) {
	ports, err := listPorts(r.Context(), a.db)
	if err != nil {
		a.serverError(w, r, u, err)
		return
	}
	var last *time.Time
	a.db.QueryRow(r.Context(), `SELECT max(started_at) FROM scans`).Scan(&last)
	s, _ := loadSettings(r.Context(), a.db)
	writeJSON(w, map[string]any{"ports": ports, "last_scan": last, "interval_minutes": s.ScanInterval})
}

func (a *App) scanAPI(w http.ResponseWriter, r *http.Request, u *User) {
	if err := a.runScan(r.Context()); err != nil {
		a.serverError(w, r, u, err)
		return
	}
	a.portsAPI(w, r, u)
}

// ---- own account ------------------------------------------------------

type accountData struct {
	QR            template.URL
	Secret        string
	RecoveryCodes []string
}

func (a *App) showAccount(w http.ResponseWriter, r *http.Request, u *User, status int, errMsg string, d accountData) {
	a.render(w, r, status, "account", page{User: u, Active: "account", Error: errMsg, Data: d})
}

func (a *App) accountPage(w http.ResponseWriter, r *http.Request, u *User) {
	a.showAccount(w, r, u, http.StatusOK, "", accountData{})
}

// confirmPassword re-checks the password before a sensitive change.
func (a *App) confirmPassword(r *http.Request, u *User, password string) bool {
	key := fmt.Sprintf("confirm|%d", u.ID)
	if !a.limit.attempt(key) {
		return false
	}
	var hash string
	if a.db.QueryRow(r.Context(), `SELECT password_hash FROM users WHERE id = $1`, u.ID).Scan(&hash) != nil || !passwordMatches(hash, password) {
		return false
	}
	a.limit.reset(key)
	return true
}

func (a *App) changePassword(w http.ResponseWriter, r *http.Request, u *User) {
	next := r.PostFormValue("new_password")
	var msg string
	switch {
	case !a.confirmPassword(r, u, r.PostFormValue("current_password")):
		msg = "The current password is not correct (or too many attempts)."
	case next != r.PostFormValue("repeat_password"):
		msg = "The new passwords do not match."
	case next == r.PostFormValue("current_password"):
		msg = "Choose a password different from the current one."
	default:
		if err := checkPassword(next); err != nil {
			msg = capitalise(err.Error()) + "."
		}
	}
	if msg != "" {
		a.showAccount(w, r, u, http.StatusBadRequest, msg, accountData{})
		return
	}
	hash, err := hashPassword(next)
	if err == nil {
		_, err = a.db.Exec(r.Context(), `UPDATE users SET password_hash = $2, must_change = false WHERE id = $1`, u.ID, hash)
	}
	if err == nil {
		// sign out every other session, then start a fresh one
		_, err = a.db.Exec(r.Context(), `DELETE FROM sessions WHERE user_id = $1`, u.ID)
	}
	if err == nil {
		err = a.newSession(r.Context(), w, u.ID, false)
	}
	if err != nil {
		a.serverError(w, r, u, err)
		return
	}
	http.Redirect(w, r, "/account?ok=password", http.StatusSeeOther)
}

func (a *App) enrolment(r *http.Request, u *User, secret []byte) (accountData, error) {
	s, err := loadSettings(r.Context(), a.db)
	if err != nil {
		return accountData{}, err
	}
	enc := b32.EncodeToString(secret)
	label := url.PathEscape(strings.ReplaceAll(s.AppName, ":", "") + ":" + u.Username)
	uri := "otpauth://totp/" + label + "?secret=" + enc + "&issuer=" + url.QueryEscape(s.AppName)
	png, err := qrcode.Encode(uri, qrcode.Medium, 220)
	if err != nil {
		return accountData{}, err
	}
	return accountData{QR: template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png)), Secret: enc}, nil
}

func (a *App) totpStart(w http.ResponseWriter, r *http.Request, u *User) {
	if u.TOTPEnabled {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	secret := randomBytes(20)
	_, err := a.db.Exec(r.Context(), `UPDATE users SET totp_secret = $2 WHERE id = $1 AND NOT totp_enabled`, u.ID, seal(a.cfg.SecretKey, secret))
	var d accountData
	if err == nil {
		d, err = a.enrolment(r, u, secret)
	}
	if err != nil {
		a.serverError(w, r, u, err)
		return
	}
	a.showAccount(w, r, u, http.StatusOK, "", d)
}

func (a *App) totpConfirm(w http.ResponseWriter, r *http.Request, u *User) {
	var box []byte
	if err := a.db.QueryRow(r.Context(), `SELECT totp_secret FROM users WHERE id = $1`, u.ID).Scan(&box); err != nil {
		a.serverError(w, r, u, err)
		return
	}
	secret, err := unseal(a.cfg.SecretKey, box)
	if err != nil || u.TOTPEnabled {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	step, ok := verifyTOTP(secret, r.PostFormValue("code"), 0, time.Now())
	if !ok {
		d, err := a.enrolment(r, u, secret)
		if err != nil {
			a.serverError(w, r, u, err)
			return
		}
		a.showAccount(w, r, u, http.StatusBadRequest, "That code did not match. Check the clock on your phone and try again.", d)
		return
	}
	codes := newRecoveryCodes()
	err = pgx.BeginFunc(r.Context(), a.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `UPDATE users SET totp_enabled = true, totp_last_step = $2 WHERE id = $1`, u.ID, step); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM recovery_codes WHERE user_id = $1`, u.ID); err != nil {
			return err
		}
		for _, c := range codes {
			if _, err := tx.Exec(r.Context(), `INSERT INTO recovery_codes VALUES ($1,$2)`, u.ID, recoveryHash(c)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		a.serverError(w, r, u, err)
		return
	}
	u.TOTPEnabled = true
	a.showAccount(w, r, u, http.StatusOK, "", accountData{RecoveryCodes: codes})
}

func (a *App) disableTOTP(r *http.Request, userID int64) error {
	_, err := a.db.Exec(r.Context(), `UPDATE users SET totp_enabled = false, totp_secret = NULL, totp_last_step = 0 WHERE id = $1`, userID)
	if err == nil {
		_, err = a.db.Exec(r.Context(), `DELETE FROM recovery_codes WHERE user_id = $1`, userID)
	}
	return err
}

func (a *App) totpDisable(w http.ResponseWriter, r *http.Request, u *User) {
	if !a.confirmPassword(r, u, r.PostFormValue("current_password")) {
		a.showAccount(w, r, u, http.StatusBadRequest, "The password is not correct (or too many attempts).", accountData{})
		return
	}
	if err := a.disableTOTP(r, u.ID); err != nil {
		a.serverError(w, r, u, err)
		return
	}
	http.Redirect(w, r, "/account?ok=2fa-off", http.StatusSeeOther)
}

// ---- settings and branding --------------------------------------------

var hexColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

func (a *App) showSettings(w http.ResponseWriter, r *http.Request, u *User, status int, errMsg string) {
	a.render(w, r, status, "settings", page{User: u, Active: "settings", Error: errMsg})
}

func (a *App) settingsPage(w http.ResponseWriter, r *http.Request, u *User) {
	a.showSettings(w, r, u, http.StatusOK, "")
}

// readLogo returns nil data when no file was chosen. Only raster images are
// accepted: SVG can carry script.
func readLogo(r *http.Request) ([]byte, string, error) {
	f, hdr, err := r.FormFile("logo")
	if errors.Is(err, http.ErrMissingFile) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", errors.New("the upload could not be read")
	}
	defer f.Close()
	if hdr.Size > maxLogoSize {
		return nil, "", errors.New("the logo must be 512 KB or smaller")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxLogoSize))
	if err != nil {
		return nil, "", errors.New("the upload could not be read")
	}
	switch ct := http.DetectContentType(data); ct {
	case "image/png", "image/jpeg", "image/webp", "image/gif":
		return data, ct, nil
	}
	return nil, "", errors.New("the logo must be a PNG, JPEG, WebP or GIF image")
}

func (a *App) settingsSave(w http.ResponseWriter, r *http.Request, u *User) {
	if err := r.ParseMultipartForm(maxLogoSize + 64<<10); err != nil {
		a.showSettings(w, r, u, http.StatusBadRequest, "The form was too large. Keep the logo under 512 KB.")
		return
	}
	field := func(name string) string { return clean(strings.TrimSpace(r.PostFormValue(name))) }
	name := field("app_name")
	radius, errR := strconv.Atoi(field("radius"))
	interval, errI := strconv.Atoi(field("scan_interval"))
	var msg string
	switch {
	case name == "" || len(name) > 40:
		msg = "The app name must be 1 to 40 characters."
	case len(field("tagline")) > 120 || len(field("footer_text")) > 200:
		msg = "The tagline (120) or footer (200) is too long."
	case !hexColor.MatchString(field("accent")):
		msg = "The accent colour must look like #4f46e5."
	case !slices.Contains([]string{"auto", "light", "dark"}, field("theme")):
		msg = "Unknown theme."
	case !slices.Contains([]string{"comfortable", "compact"}, field("density")):
		msg = "Unknown density."
	case errR != nil || radius < 0 || radius > 24:
		msg = "Corner radius must be between 0 and 24."
	case errI != nil || interval < 1 || interval > 1440:
		msg = "Scan interval must be between 1 and 1440 minutes."
	case len(field("custom_css")) > 20000:
		msg = "Custom CSS is limited to 20,000 characters."
	}
	logo, logoType, err := readLogo(r)
	if msg == "" && err != nil {
		msg = capitalise(err.Error()) + "."
	}
	if msg != "" {
		a.showSettings(w, r, u, http.StatusBadRequest, msg)
		return
	}
	kv := map[string]string{
		"app_name": name, "tagline": field("tagline"), "footer_text": field("footer_text"),
		"accent": field("accent"), "theme": field("theme"), "density": field("density"),
		"radius": strconv.Itoa(radius), "scan_interval": strconv.Itoa(interval),
		"custom_css": field("custom_css"),
	}
	switch {
	case logo != nil:
		_, err = a.db.Exec(r.Context(), `INSERT INTO assets VALUES ('logo',$1,$2)
			ON CONFLICT (name) DO UPDATE SET content_type = $1, data = $2`, logoType, logo)
		kv["logo_version"] = strconv.FormatInt(time.Now().Unix(), 10)
	case r.PostFormValue("remove_logo") != "":
		_, err = a.db.Exec(r.Context(), `DELETE FROM assets WHERE name = 'logo'`)
		kv["logo_version"] = ""
	default:
		err = nil
	}
	if err == nil {
		err = saveSettings(r.Context(), a.db, kv)
	}
	if err != nil {
		a.serverError(w, r, u, err)
		return
	}
	select {
	case a.rescan <- struct{}{}: // apply a new interval now
	default:
	}
	http.Redirect(w, r, "/settings?ok=saved", http.StatusSeeOther)
}

// themeCSS turns the settings into CSS variables, followed by any custom CSS.
func (a *App) themeCSS(w http.ResponseWriter, r *http.Request) {
	s, err := loadSettings(r.Context(), a.db)
	if err != nil {
		log.Printf("settings: %v", err)
	}
	if !hexColor.MatchString(s.Accent) {
		s.Accent = defaultSettings().Accent
	}
	pad := "0.75rem"
	if s.Density == "compact" {
		pad = "0.35rem"
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	fmt.Fprintf(w, ":root{--accent:%s;--on-accent:%s;--radius:%dpx;--row-pad:%s}\n%s\n",
		s.Accent, contrastColor(s.Accent), s.Radius, pad, s.CustomCSS)
}

// contrastColor picks black or white text for a hex background.
func contrastColor(hex string) string {
	n, _ := strconv.ParseUint(hex[1:], 16, 32)
	if 299*(n>>16&255)+587*(n>>8&255)+114*(n&255) > 150_000 {
		return "#000000"
	}
	return "#ffffff"
}

func (a *App) logo(w http.ResponseWriter, r *http.Request) {
	var ct string
	var data []byte
	if err := a.db.QueryRow(r.Context(), `SELECT content_type, data FROM assets WHERE name = 'logo'`).Scan(&ct, &data); err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Write(data)
}

func capitalise(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func isDuplicate(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}
