#!/usr/bin/env bash
set -euo pipefail

: "${HCCS_APP_DB_PASSWORD:?HCCS_APP_DB_PASSWORD must be set}"

psql -v ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  -v app_pass="$HCCS_APP_DB_PASSWORD" <<'SQL'
SELECT format(
  'CREATE ROLE hccs_app LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT',
  :'app_pass'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'hccs_app')\gexec

SELECT format('ALTER ROLE hccs_app WITH PASSWORD %L', :'app_pass')\gexec
SQL
