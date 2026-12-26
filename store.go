package main

import (
	"context"
	_ "embed"
	"errors"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schema string

func openDB(ctx context.Context, url string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, errors.New("DATABASE_URL is not a valid PostgreSQL URL")
	}
	cfg.MaxConns = 4 // a small app; keep the server's footprint small
	cfg.MinConns = 0
	cfg.MaxConnIdleTime = 2 * time.Minute
	db, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(ctx, schema); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// seedAdmin creates the super admin on first start only.
func seedAdmin(ctx context.Context, db *pgxpool.Pool, username, password string) error {
	var exists bool
	if err := db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE is_super)`).Scan(&exists); err != nil || exists {
		return err
	}
	if err := checkPassword(password); err != nil {
		return errors.New("first start needs ADMIN_PASSWORD: " + err.Error())
	}
	if !usernameRe.MatchString(username) {
		return errors.New("ADMIN_USERNAME is not a valid username")
	}
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	_, err = db.Exec(ctx, `INSERT INTO users (username, password_hash, is_super, must_change) VALUES ($1,$2,true,true)`, username, hash)
	if err == nil {
		log.Printf("created super admin %q", username)
	}
	return err
}

// Settings are everything the Settings page can customise.
type Settings struct {
	AppName      string
	Tagline      string
	FooterText   string
	Accent       string
	Theme        string // auto, light, dark
	Radius       int
	Density      string // comfortable, compact
	CustomCSS    string
	ScanInterval int // minutes
	LogoVersion  string
}

func defaultSettings() Settings {
	return Settings{
		AppName: "Ser-Ports", Tagline: "Every open port on this server, at a glance.",
		Accent: "#4f46e5", Theme: "auto", Radius: 12, Density: "comfortable", ScanInterval: 10,
	}
}

func loadSettings(ctx context.Context, db *pgxpool.Pool) (Settings, error) {
	s := defaultSettings()
	rows, err := db.Query(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return s, err
	}
	var k, v string
	_, err = pgx.ForEachRow(rows, []any{&k, &v}, func() error {
		switch k {
		case "app_name":
			s.AppName = v
		case "tagline":
			s.Tagline = v
		case "footer_text":
			s.FooterText = v
		case "accent":
			s.Accent = v
		case "theme":
			s.Theme = v
		case "radius":
			s.Radius, _ = strconv.Atoi(v)
		case "density":
			s.Density = v
		case "custom_css":
			s.CustomCSS = v
		case "scan_interval":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				s.ScanInterval = n
			}
		case "logo_version":
			s.LogoVersion = v
		}
		return nil
	})
	return s, err
}

func saveSettings(ctx context.Context, db *pgxpool.Pool, kv map[string]string) error {
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		for k, v := range kv {
			if _, err := tx.Exec(ctx, `INSERT INTO settings VALUES ($1,$2) ON CONFLICT (key) DO UPDATE SET value = $2`, k, v); err != nil {
				return err
			}
		}
		return nil
	})
}

func savePorts(ctx context.Context, db *pgxpool.Pool, ports []Port, started time.Time) error {
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		keys := make([]string, 0, len(ports))
		for _, p := range ports {
			key := strings.Join([]string{p.Proto, strconv.Itoa(p.Port), p.Process, p.Service, p.Username}, "|")
			keys = append(keys, key)
			_, err := tx.Exec(ctx, `
				INSERT INTO ports (key, proto, port, addresses, exposure, username, pid, process, service, command, source, connections)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
				ON CONFLICT (key) DO UPDATE SET addresses=$4, exposure=$5, pid=$7, command=$10, source=$11, connections=$12, last_seen=now()`,
				key, p.Proto, p.Port, p.Addresses, p.Exposure, p.Username, p.PID,
				clean(p.Process), clean(p.Service), clean(p.Command), p.Source, p.Connections)
			if err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM ports WHERE key <> ALL($1)`, keys); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO scans (started_at, duration_ms, port_count) VALUES ($1,$2,$3)`,
			started, time.Since(started).Milliseconds(), len(ports)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM scans WHERE started_at < now() - interval '7 days'`)
		return err
	})
}

// clean drops bytes PostgreSQL text columns reject.
func clean(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "?"), "\x00", "")
}

func listPorts(ctx context.Context, db *pgxpool.Pool) ([]Port, error) {
	rows, err := db.Query(ctx, `SELECT proto, port, addresses, exposure, username, pid, process, service, command, source, connections, first_seen FROM ports ORDER BY port, proto`)
	if err != nil {
		return nil, err
	}
	out := []Port{}
	var p Port
	_, err = pgx.ForEachRow(rows, []any{&p.Proto, &p.Port, &p.Addresses, &p.Exposure, &p.Username, &p.PID, &p.Process, &p.Service, &p.Command, &p.Source, &p.Connections, &p.FirstSeen}, func() error {
		c := p
		c.Addresses = append([]string(nil), p.Addresses...)
		out = append(out, c)
		return nil
	})
	return out, err
}
