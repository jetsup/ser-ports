# Ser-Ports

A small, self-hosted dashboard of the ports open on a Linux server: port,
service, app, command, owner, where it listens and how many connections it has.

- One Go binary, PostgreSQL for storage, a few KB of vanilla JavaScript
- Passive scanning every 10 minutes (configurable): it only reads `/proc`, and
  never connects to, probes or restarts anything
- Sortable table with search across port, service, app and command
- Sign-in, users and groups, one super admin, optional TOTP 2FA
- Rebrandable from the Settings page: name, logo, tagline, footer, accent
  colour, light/dark theme, density, corner radius and custom CSS

## Quick start

Needs Linux, Go 1.25+ and PostgreSQL.

```sh
cp .env.example .env          # then fill it in
sudo scripts/setup-db.sh      # creates the database role and database
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o ser-ports .
./ser-ports                     # http://127.0.0.1:30000
```

Sign in with `ADMIN_USERNAME` / `ADMIN_PASSWORD` from `.env`; you are asked to
choose a new password. Tables are created automatically. To keep it running,
see `deploy/ser-ports.service`.

## What it can see without root

Ser-Ports runs as an ordinary user. Every listening port is listed, but Linux only
lets a user see which process holds *their own* sockets. The badge on each row
says how the app was named:

| Badge    | Meaning |
|----------|---------|
| (none)   | the owning process was read directly |
| `docker` | from the container list (needs `DOCKER_SOCKET`) |
| `likely` | inferred from the socket's owner and the port number |
| `by port`| only the usual service for that port is known |
| `unknown`| owned by another user |

Running the binary as root names everything, but then the whole web app is root;
that is not recommended on an exposed host.

## Access

| Permission       | Allows |
|------------------|--------|
| `ports.view`     | see the port list |
| `ports.scan`     | "Scan now" |
| `settings.manage`| the Settings page |
| `users.manage`   | users and groups, limited to permissions the manager holds |

The super admin has all of them and cannot be edited or deleted by others.
Permissions can be granted to a user directly or through groups.

## Security notes

- Serve it over HTTPS (reverse proxy) and set `COOKIE_SECURE=true` before
  exposing it beyond localhost. A port list is useful to an attacker.
- Command lines are shown to viewers. Values that look like passwords or tokens
  are masked, on a best-effort basis.
- Behind a reverse proxy, sign-in rate limiting is per proxy address and
  username.
- Lost super admin password: `DELETE FROM users WHERE is_super;` then restart,
  which recreates it from `.env`.

## Development

`go test ./...`
