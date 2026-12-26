package main

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed web
var webFS embed.FS

const (
	cookieName  = "ser_ports_session"
	sessionTTL  = 12 * time.Hour
	pendingTTL  = 5 * time.Minute
	maxLogoSize = 512 << 10
)

type App struct {
	cfg    Config
	db     *pgxpool.Pool
	pages  map[string]*template.Template
	limit  *limiter
	scanMu sync.Mutex
	rescan chan struct{} // wakes the loop when the interval changes
}

func newApp(cfg Config, db *pgxpool.Pool) *App {
	return &App{cfg: cfg, db: db, pages: parsePages(), limit: newLimiter(), rescan: make(chan struct{}, 1)}
}

// assetURL adds a content hash, so browsers pick up new files right after an
// upgrade instead of serving old ones from cache.
func assetURL(name string) (string, error) {
	data, err := webFS.ReadFile("web/static/" + name)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return "/static/" + name + "?v=" + hex.EncodeToString(sum[:6]), nil
}

func parsePages() map[string]*template.Template {
	funcs := template.FuncMap{
		"asset": assetURL,
		"swatches": func() []string {
			return []string{"#4f46e5", "#2563eb", "#0891b2", "#059669", "#ca8a04", "#ea580c", "#dc2626", "#db2777", "#7c3aed"}
		},
		"has": func(list any, v any) bool {
			switch l := list.(type) {
			case []string:
				for _, x := range l {
					if x == v {
						return true
					}
				}
			case []int64:
				for _, x := range l {
					if x == v {
						return true
					}
				}
			}
			return false
		},
		"dict": func(kv ...any) map[string]any {
			m := map[string]any{}
			for i := 0; i+1 < len(kv); i += 2 {
				m[kv[i].(string)] = kv[i+1]
			}
			return m
		},
	}
	pages := map[string]*template.Template{}
	for _, name := range []string{"login", "code", "ports", "account", "settings", "access", "message"} {
		pages[name] = template.Must(template.New("layout.html").Funcs(funcs).ParseFS(webFS,
			"web/templates/layout.html", "web/templates/"+name+".html"))
	}
	return pages
}

type page struct {
	S      Settings
	User   *User
	Active string
	Flash  string
	Error  string
	Data   any
	// Collapsed keeps the sidebar narrow, remembered in a cookie so the page
	// does not jump while loading.
	Collapsed bool
}

func (a *App) render(w http.ResponseWriter, r *http.Request, status int, name string, p page) {
	s, err := loadSettings(r.Context(), a.db)
	if err != nil {
		log.Printf("settings: %v", err)
	}
	p.S = s
	if c, err := r.Cookie("sidebar"); err == nil {
		p.Collapsed = c.Value == "collapsed"
	}
	if p.Flash == "" {
		p.Flash = flashes[r.URL.Query().Get("ok")]
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := a.pages[name].Execute(w, p); err != nil {
		log.Printf("render %s: %v", name, err)
	}
}

// flashes are fixed messages, so the URL can never inject text into a page.
var flashes = map[string]string{
	"saved":    "Changes saved.",
	"password": "Password changed.",
	"2fa-off":  "Two-factor authentication is now off.",
	"created":  "Created.",
	"deleted":  "Deleted.",
}

func (a *App) fail(w http.ResponseWriter, r *http.Request, u *User, status int, msg string) {
	a.render(w, r, status, "message", page{User: u, Error: msg})
}

func (a *App) serverError(w http.ResponseWriter, r *http.Request, u *User, err error) {
	log.Printf("%s %s: %v", r.Method, r.URL.Path, err)
	a.fail(w, r, u, http.StatusInternalServerError, "Something went wrong. The server log has the details.")
}

func (a *App) setCookie(w http.ResponseWriter, token string, ttl time.Duration) {
	maxAge := int(ttl.Seconds())
	if token == "" {
		maxAge = -1
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: token, Path: "/", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: a.cfg.CookieSecure,
	})
}

func (a *App) newSession(ctx context.Context, w http.ResponseWriter, userID int64, pending bool) error {
	ttl := sessionTTL
	if pending {
		ttl = pendingTTL
	}
	token := b32.EncodeToString(randomBytes(32))
	_, err := a.db.Exec(ctx, `INSERT INTO sessions VALUES ($1,$2,$3,$4)`, tokenHash(token), userID, pending, time.Now().Add(ttl))
	if err != nil {
		return err
	}
	a.db.Exec(ctx, `DELETE FROM sessions WHERE expires_at < now()`)
	a.setCookie(w, token, ttl)
	return nil
}

const userColumns = `u.id, u.username, u.is_super, u.disabled, u.must_change, u.totp_enabled, u.permissions,
	ARRAY(SELECT DISTINCT p FROM (
		SELECT unnest(u.permissions) AS p
		UNION ALL
		SELECT unnest(g.permissions) FROM user_groups ug JOIN groups g ON g.id = ug.group_id WHERE ug.user_id = u.id
	) x),
	ARRAY(SELECT group_id FROM user_groups WHERE user_id = u.id)`

func scanUser(row pgx.Row) (*User, error) {
	u := &User{}
	err := row.Scan(&u.ID, &u.Username, &u.IsSuper, &u.Disabled, &u.MustChange, &u.TOTPEnabled, &u.Own, &u.Effective, &u.GroupIDs)
	return u, err
}

func (a *App) userByID(ctx context.Context, id int64) (*User, error) {
	return scanUser(a.db.QueryRow(ctx, `SELECT `+userColumns+` FROM users u WHERE u.id = $1`, id))
}

// session returns the signed-in user; pending is true while 2FA is outstanding.
func (a *App) session(r *http.Request) (u *User, pending bool, err error) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil, false, nil
	}
	u = &User{}
	err = a.db.QueryRow(r.Context(), `SELECT `+userColumns+`, s.pending_2fa FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1 AND s.expires_at > now() AND NOT u.disabled`, tokenHash(c.Value)).
		Scan(&u.ID, &u.Username, &u.IsSuper, &u.Disabled, &u.MustChange, &u.TOTPEnabled, &u.Own, &u.Effective, &u.GroupIDs, &pending)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return u, pending, nil
}

type handler func(w http.ResponseWriter, r *http.Request, u *User)

// auth requires a full session and, optionally, a permission.
func (a *App) auth(perm string, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		api := strings.HasPrefix(r.URL.Path, "/api/")
		u, pending, err := a.session(r)
		switch {
		case err != nil:
			a.serverError(w, r, nil, err)
		case u == nil || pending:
			if api {
				http.Error(w, "sign in required", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		case u.MustChange && r.URL.Path != "/account" && r.URL.Path != "/account/password":
			if api {
				http.Error(w, "password change required", http.StatusForbidden)
				return
			}
			http.Redirect(w, r, "/account", http.StatusSeeOther)
		case perm != "" && !u.Can(perm):
			if api {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			a.fail(w, r, u, http.StatusForbidden, "You do not have access to this page. Ask the super admin to grant it.")
		default:
			h(w, r, u)
		}
	}
}

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(webFS, "web/static")
	files := http.StripPrefix("/static/", http.FileServerFS(static))
	mux.HandleFunc("GET /static/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		files.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /theme.css", a.themeCSS)
	mux.HandleFunc("GET /logo", a.logo)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })

	mux.HandleFunc("GET /login", a.loginForm)
	mux.HandleFunc("POST /login", a.login)
	mux.HandleFunc("GET /login/code", a.codeForm)
	mux.HandleFunc("POST /login/code", a.code)
	mux.HandleFunc("POST /logout", a.logout)

	mux.HandleFunc("GET /{$}", a.auth(PermView, a.portsPage))
	mux.HandleFunc("GET /api/ports", a.auth(PermView, a.portsAPI))
	mux.HandleFunc("POST /api/scan", a.auth(PermScan, a.scanAPI))

	mux.HandleFunc("GET /account", a.auth("", a.accountPage))
	mux.HandleFunc("POST /account/password", a.auth("", a.changePassword))
	mux.HandleFunc("POST /account/2fa/start", a.auth("", a.totpStart))
	mux.HandleFunc("POST /account/2fa/confirm", a.auth("", a.totpConfirm))
	mux.HandleFunc("POST /account/2fa/disable", a.auth("", a.totpDisable))

	mux.HandleFunc("GET /settings", a.auth(PermSettings, a.settingsPage))
	mux.HandleFunc("POST /settings", a.auth(PermSettings, a.settingsSave))

	mux.HandleFunc("GET /access", a.auth(PermUsers, a.accessPage))
	mux.HandleFunc("POST /access/users", a.auth(PermUsers, a.userCreate))
	mux.HandleFunc("POST /access/users/{id}", a.auth(PermUsers, a.userUpdate))
	mux.HandleFunc("POST /access/groups", a.auth(PermUsers, a.groupCreate))
	mux.HandleFunc("POST /access/groups/{id}", a.auth(PermUsers, a.groupUpdate))

	// rejects cross-site POSTs (CSRF) using Sec-Fetch-Site / Origin
	protected := http.NewCrossOriginProtection().Handler(mux)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		r.Body = http.MaxBytesReader(w, r.Body, maxLogoSize+128<<10)
		protected.ServeHTTP(w, r)
	})
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (a *App) runScan(ctx context.Context) error {
	a.scanMu.Lock()
	defer a.scanMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	started := time.Now()
	ports, err := scanPorts(ctx, a.cfg.DockerSocket)
	if err != nil {
		return err
	}
	return savePorts(ctx, a.db, ports, started)
}

func (a *App) scanLoop(ctx context.Context) {
	if err := a.runScan(ctx); err != nil {
		log.Printf("scan: %v", err)
	}
	last := time.Now()
	for {
		s, err := loadSettings(ctx, a.db)
		if err != nil {
			log.Printf("settings: %v", err)
		}
		wait := time.Until(last.Add(time.Duration(s.ScanInterval) * time.Minute))
		select {
		case <-ctx.Done():
			return
		case <-a.rescan:
			continue
		case <-time.After(max(wait, 0)):
		}
		if err := a.runScan(ctx); err != nil {
			log.Printf("scan: %v", err)
		}
		last = time.Now()
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

func pathID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id
}
