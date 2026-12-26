package main

// Users and groups. The super admin can do everything here. A user granted
// "users.manage" can only hand out permissions they hold themselves, and can
// only touch users and groups that hold nothing beyond that.

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

type Group struct {
	ID          int64
	Name        string
	Permissions []string
	Members     int
}

type userRow struct {
	*User
	Editable bool
}

type groupRow struct {
	Group
	Editable bool
}

type accessData struct {
	Users       []userRow
	Groups      []groupRow
	Permissions []Permission // those the viewer may grant
}

func (a *App) listGroups(ctx context.Context) ([]Group, error) {
	rows, err := a.db.Query(ctx, `SELECT g.id, g.name, g.permissions, (SELECT count(*) FROM user_groups ug WHERE ug.group_id = g.id)
		FROM groups g ORDER BY g.name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Group])
}

func (a *App) listUsers(ctx context.Context) ([]*User, error) {
	rows, err := a.db.Query(ctx, `SELECT `+userColumns+` FROM users u ORDER BY u.is_super DESC, u.username`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (*User, error) { return scanUser(r) })
}

func (a *App) showAccess(w http.ResponseWriter, r *http.Request, u *User, status int, errMsg string) {
	users, err := a.listUsers(r.Context())
	var groups []Group
	if err == nil {
		groups, err = a.listGroups(r.Context())
	}
	if err != nil {
		a.serverError(w, r, u, err)
		return
	}
	var d accessData
	for _, x := range users {
		d.Users = append(d.Users, userRow{x, u.canManage(x)})
	}
	for _, g := range groups {
		d.Groups = append(d.Groups, groupRow{g, u.holdsAll(g.Permissions)})
	}
	for _, p := range allPermissions {
		if u.Can(p.ID) {
			d.Permissions = append(d.Permissions, p)
		}
	}
	a.render(w, r, status, "access", page{User: u, Active: "access", Error: errMsg, Data: d})
}

func (a *App) accessPage(w http.ResponseWriter, r *http.Request, u *User) {
	a.showAccess(w, r, u, http.StatusOK, "")
}

// formGrants reads the ticked permissions and groups, refusing anything the
// actor may not hand out.
func (a *App) formGrants(r *http.Request, actor *User) (perms []string, groupIDs []int64, ok bool, err error) {
	r.ParseForm()
	perms = []string{}
	for _, p := range allPermissions {
		if slices.Contains(r.PostForm["perm"], p.ID) {
			perms = append(perms, p.ID)
		}
	}
	if !actor.holdsAll(perms) {
		return nil, nil, false, nil
	}
	groups, err := a.listGroups(r.Context())
	if err != nil {
		return nil, nil, false, err
	}
	for _, g := range groups {
		if slices.Contains(r.PostForm["group"], strconv.FormatInt(g.ID, 10)) {
			if !actor.holdsAll(g.Permissions) {
				return nil, nil, false, nil
			}
			groupIDs = append(groupIDs, g.ID)
		}
	}
	return perms, groupIDs, true, nil
}

func setGroups(ctx context.Context, tx pgx.Tx, userID int64, groupIDs []int64) error {
	if _, err := tx.Exec(ctx, `DELETE FROM user_groups WHERE user_id = $1`, userID); err != nil {
		return err
	}
	for _, g := range groupIDs {
		if _, err := tx.Exec(ctx, `INSERT INTO user_groups VALUES ($1,$2)`, userID, g); err != nil {
			return err
		}
	}
	return nil
}

const forbiddenGrant = "You can only grant access that you have yourself."

func (a *App) userCreate(w http.ResponseWriter, r *http.Request, u *User) {
	name := strings.ToLower(strings.TrimSpace(r.PostFormValue("username")))
	password := r.PostFormValue("password")
	if !usernameRe.MatchString(name) {
		a.showAccess(w, r, u, http.StatusBadRequest, "Usernames are 2–32 characters: a–z, 0–9, dot, dash, underscore.")
		return
	}
	if err := checkPassword(password); err != nil {
		a.showAccess(w, r, u, http.StatusBadRequest, capitalise(err.Error())+".")
		return
	}
	perms, groupIDs, ok, err := a.formGrants(r, u)
	if err != nil {
		a.serverError(w, r, u, err)
		return
	}
	if !ok {
		a.showAccess(w, r, u, http.StatusForbidden, forbiddenGrant)
		return
	}
	hash, err := hashPassword(password)
	if err == nil {
		err = pgx.BeginFunc(r.Context(), a.db, func(tx pgx.Tx) error {
			var id int64
			if err := tx.QueryRow(r.Context(), `INSERT INTO users (username, password_hash, permissions, must_change)
				VALUES ($1,$2,$3,true) RETURNING id`, name, hash, perms).Scan(&id); err != nil {
				return err
			}
			return setGroups(r.Context(), tx, id, groupIDs)
		})
	}
	switch {
	case isDuplicate(err):
		a.showAccess(w, r, u, http.StatusConflict, "That username is taken.")
	case err != nil:
		a.serverError(w, r, u, err)
	default:
		http.Redirect(w, r, "/access?ok=created", http.StatusSeeOther)
	}
}

func (a *App) userUpdate(w http.ResponseWriter, r *http.Request, u *User) {
	target, err := a.userByID(r.Context(), pathID(r))
	if err != nil {
		a.showAccess(w, r, u, http.StatusNotFound, "That user no longer exists.")
		return
	}
	// your own account is changed on the Account page
	if !u.canManage(target) || target.ID == u.ID || target.IsSuper {
		a.showAccess(w, r, u, http.StatusForbidden, "You cannot change that account here.")
		return
	}
	ctx := r.Context()
	ok := "saved"
	switch r.PostFormValue("action") {
	case "delete":
		ok = "deleted"
		_, err = a.db.Exec(ctx, `DELETE FROM users WHERE id = $1 AND NOT is_super`, target.ID)
	case "reset_2fa":
		err = a.disableTOTP(r, target.ID)
	case "save":
		perms, groupIDs, allowed, gerr := a.formGrants(r, u)
		if gerr != nil {
			a.serverError(w, r, u, gerr)
			return
		}
		if !allowed {
			a.showAccess(w, r, u, http.StatusForbidden, forbiddenGrant)
			return
		}
		password := r.PostFormValue("password")
		var hash string
		if password != "" {
			if perr := checkPassword(password); perr != nil {
				a.showAccess(w, r, u, http.StatusBadRequest, capitalise(perr.Error())+".")
				return
			}
			if hash, err = hashPassword(password); err != nil {
				a.serverError(w, r, u, err)
				return
			}
		}
		disabled := r.PostFormValue("disabled") != ""
		err = pgx.BeginFunc(ctx, a.db, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `UPDATE users SET permissions = $2, disabled = $3 WHERE id = $1`, target.ID, perms, disabled); err != nil {
				return err
			}
			if hash != "" {
				if _, err := tx.Exec(ctx, `UPDATE users SET password_hash = $2, must_change = true WHERE id = $1`, target.ID, hash); err != nil {
					return err
				}
			}
			if disabled || hash != "" {
				if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, target.ID); err != nil {
					return err
				}
			}
			return setGroups(ctx, tx, target.ID, groupIDs)
		})
	default:
		a.showAccess(w, r, u, http.StatusBadRequest, "Unknown action.")
		return
	}
	if err != nil {
		a.serverError(w, r, u, err)
		return
	}
	http.Redirect(w, r, "/access?ok="+ok, http.StatusSeeOther)
}

func validGroupName(s string) bool { return s != "" && len(s) <= 40 }

func (a *App) groupCreate(w http.ResponseWriter, r *http.Request, u *User) {
	name := clean(strings.TrimSpace(r.PostFormValue("name")))
	perms, _, ok, err := a.formGrants(r, u)
	switch {
	case err != nil:
		a.serverError(w, r, u, err)
		return
	case !ok:
		a.showAccess(w, r, u, http.StatusForbidden, forbiddenGrant)
		return
	case !validGroupName(name):
		a.showAccess(w, r, u, http.StatusBadRequest, "Group names are 1–40 characters.")
		return
	}
	_, err = a.db.Exec(r.Context(), `INSERT INTO groups (name, permissions) VALUES ($1,$2)`, name, perms)
	switch {
	case isDuplicate(err):
		a.showAccess(w, r, u, http.StatusConflict, "A group with that name exists.")
	case err != nil:
		a.serverError(w, r, u, err)
	default:
		http.Redirect(w, r, "/access?ok=created", http.StatusSeeOther)
	}
}

func (a *App) groupUpdate(w http.ResponseWriter, r *http.Request, u *User) {
	id := pathID(r)
	var current []string
	if err := a.db.QueryRow(r.Context(), `SELECT permissions FROM groups WHERE id = $1`, id).Scan(&current); err != nil {
		a.showAccess(w, r, u, http.StatusNotFound, "That group no longer exists.")
		return
	}
	if !u.holdsAll(current) {
		a.showAccess(w, r, u, http.StatusForbidden, "You cannot change that group.")
		return
	}
	var err error
	ok := "saved"
	switch r.PostFormValue("action") {
	case "delete":
		ok = "deleted"
		_, err = a.db.Exec(r.Context(), `DELETE FROM groups WHERE id = $1`, id)
	case "save":
		name := clean(strings.TrimSpace(r.PostFormValue("name")))
		perms, _, allowed, gerr := a.formGrants(r, u)
		switch {
		case gerr != nil:
			a.serverError(w, r, u, gerr)
			return
		case !allowed:
			a.showAccess(w, r, u, http.StatusForbidden, forbiddenGrant)
			return
		case !validGroupName(name):
			a.showAccess(w, r, u, http.StatusBadRequest, "Group names are 1–40 characters.")
			return
		}
		_, err = a.db.Exec(r.Context(), `UPDATE groups SET name = $2, permissions = $3 WHERE id = $1`, id, name, perms)
	default:
		a.showAccess(w, r, u, http.StatusBadRequest, "Unknown action.")
		return
	}
	switch {
	case isDuplicate(err):
		a.showAccess(w, r, u, http.StatusConflict, "A group with that name exists.")
	case err != nil:
		a.serverError(w, r, u, err)
	default:
		http.Redirect(w, r, "/access?ok="+ok, http.StatusSeeOther)
	}
}
