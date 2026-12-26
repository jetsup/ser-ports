#!/bin/sh
# Creates the PostgreSQL role and database named in DATABASE_URL (.env).
# Usage: sudo scripts/setup-db.sh
set -eu
env_file="$(dirname "$0")/../.env"
url=$(sed -n 's/^DATABASE_URL=//p' "$env_file")
re='^postgres(ql)?://([a-z_][a-z0-9_]*):([A-Za-z0-9]+)@[^/]+/([a-z_][a-z0-9_]*)(\?.*)?$'
echo "$url" | grep -Eq "$re" || { echo "DATABASE_URL in .env must be postgres://user:alnumpassword@host:port/dbname" >&2; exit 1; }
user=$(echo "$url" | sed -E "s#$re#\\2#")
pass=$(echo "$url" | sed -E "s#$re#\\3#")
db=$(echo "$url" | sed -E "s#$re#\\4#")

# the password goes over stdin so it never appears in the process list
runuser -u postgres -- psql -v ON_ERROR_STOP=1 -q -d postgres <<SQL
SET log_statement = 'none';
SELECT 'CREATE ROLE $user LOGIN' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$user') \gexec
ALTER ROLE $user LOGIN PASSWORD '$pass';
SELECT 'CREATE DATABASE $db OWNER $user' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = '$db') \gexec
SQL
echo "Role '$user' and database '$db' are ready."
