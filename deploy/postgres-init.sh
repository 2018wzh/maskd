#!/bin/sh
set -eu

# Provision least-privilege PostgreSQL runtime role `maskd_app` scoped strictly to the `maskd` database.
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  --set=app_password="$MASKD_PG_APP_PASSWORD" <<'EOSQL'
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'maskd_app') THEN
    CREATE ROLE maskd_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION;
  END IF;
END
$$;
ALTER ROLE maskd_app WITH PASSWORD :'app_password';
REVOKE ALL ON DATABASE maskd FROM PUBLIC;
GRANT CONNECT ON DATABASE maskd TO maskd_app;
GRANT USAGE, CREATE ON SCHEMA public TO maskd_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO maskd_app;
EOSQL
