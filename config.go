package main

import (
	"bufio"
	"crypto/sha256"
	"errors"
	"os"
	"strings"
)

type Config struct {
	Addr          string
	DatabaseURL   string
	SecretKey     [32]byte // encrypts 2FA secrets at rest
	AdminUser     string
	AdminPassword string
	CookieSecure  bool
	DockerSocket  string // empty disables Docker lookups
}

// loadDotEnv reads KEY=VALUE lines. Real environment variables win.
func loadDotEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		if _, set := os.LookupEnv(k); !set {
			os.Setenv(k, v)
		}
	}
}

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

func loadConfig() (Config, error) {
	loadDotEnv(".env")
	c := Config{
		Addr:          env("HOST", "127.0.0.1") + ":" + env("PORT", "30000"),
		DatabaseURL:   env("DATABASE_URL", ""),
		AdminUser:     strings.ToLower(env("ADMIN_USERNAME", "admin")),
		AdminPassword: env("ADMIN_PASSWORD", ""),
		CookieSecure:  env("COOKIE_SECURE", "false") == "true",
		DockerSocket:  env("DOCKER_SOCKET", ""),
	}
	if c.DatabaseURL == "" {
		return c, errors.New("DATABASE_URL is not set (copy .env.example to .env)")
	}
	secret := env("APP_SECRET", "")
	if len(secret) < 32 {
		return c, errors.New("APP_SECRET must be at least 32 characters (openssl rand -hex 32)")
	}
	c.SecretKey = sha256.Sum256([]byte(secret))
	return c, nil
}
