CREATE TABLE IF NOT EXISTS users (
    id              bigserial PRIMARY KEY,
    username        text        NOT NULL UNIQUE,
    password_hash   text        NOT NULL,
    is_super        boolean     NOT NULL DEFAULT false,
    disabled        boolean     NOT NULL DEFAULT false,
    must_change     boolean     NOT NULL DEFAULT false,
    permissions     text[]      NOT NULL DEFAULT '{}',
    totp_secret     bytea,
    totp_enabled    boolean     NOT NULL DEFAULT false,
    totp_last_step  bigint      NOT NULL DEFAULT 0,
    created_at      timestamptz NOT NULL DEFAULT now()
);
-- there can only ever be one super admin
CREATE UNIQUE INDEX IF NOT EXISTS users_one_super ON users (is_super) WHERE is_super;

CREATE TABLE IF NOT EXISTS groups (
    id          bigserial PRIMARY KEY,
    name        text   NOT NULL UNIQUE,
    permissions text[] NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS user_groups (
    user_id  bigint NOT NULL REFERENCES users  ON DELETE CASCADE,
    group_id bigint NOT NULL REFERENCES groups ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
);

CREATE TABLE IF NOT EXISTS recovery_codes (
    user_id   bigint NOT NULL REFERENCES users ON DELETE CASCADE,
    code_hash bytea  NOT NULL,
    PRIMARY KEY (user_id, code_hash)
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash  bytea PRIMARY KEY,
    user_id     bigint      NOT NULL REFERENCES users ON DELETE CASCADE,
    pending_2fa boolean     NOT NULL DEFAULT false,
    expires_at  timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key   text PRIMARY KEY,
    value text NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    name         text PRIMARY KEY,
    content_type text  NOT NULL,
    data         bytea NOT NULL
);

-- latest snapshot only; first_seen survives between scans
CREATE TABLE IF NOT EXISTS ports (
    key         text PRIMARY KEY,
    proto       text        NOT NULL,
    port        integer     NOT NULL,
    addresses   text[]      NOT NULL,
    exposure    text        NOT NULL,
    username    text        NOT NULL,
    pid         integer     NOT NULL,
    process     text        NOT NULL,
    service     text        NOT NULL,
    command     text        NOT NULL,
    source      text        NOT NULL,
    connections integer     NOT NULL,
    first_seen  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS scans (
    id          bigserial PRIMARY KEY,
    started_at  timestamptz NOT NULL,
    duration_ms integer     NOT NULL,
    port_count  integer     NOT NULL
);
