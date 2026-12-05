-- Idempotent PostgreSQL security hardening script for M4 Text-to-SQL.
-- Must be executed by a PostgreSQL superuser / database owner (e.g., postgres).
--
-- Usage:
--   psql -U postgres -d m4_company -v readonly_password="'<STRONG_PASSWORD>'" -f database/security/setup_readonly_role.sql
--
-- After running, set READONLY_DATABASE_URL in .env:
--   READONLY_DATABASE_URL=postgresql+psycopg://m4_readonly:<STRONG_PASSWORD>@localhost:5432/m4_company
-- And verify with:
--   python -m app.security.db_privileges

\set ON_ERROR_STOP on

-- 1. Create a dedicated non-privileged owner role (optional NOLOGIN) so the
--    application role never owns any tables or sequences.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'm4_schema_owner') THEN
        CREATE ROLE m4_schema_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    END IF;
END $$;

-- 2. Create separate read-only login role for query execution.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'm4_readonly') THEN
        EXECUTE format(
            'CREATE ROLE m4_readonly LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
            coalesce(current_setting('m4.readonly_password', true), 'ChangeMe_ReadOnly_2026!')
        );
    END IF;
END $$;

-- 3. Reassign ownership of all existing public tables and sequences away from
--    application users to m4_schema_owner.
DO $$
DECLARE
    obj RECORD;
BEGIN
    FOR obj IN
        SELECT schemaname, tablename
        FROM pg_tables
        WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
    LOOP
        EXECUTE format('ALTER TABLE %I.%I OWNER TO m4_schema_owner', obj.schemaname, obj.tablename);
    END LOOP;

    FOR obj IN
        SELECT n.nspname AS schemaname, c.relname AS seqname
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relkind = 'S'
          AND n.nspname NOT IN ('pg_catalog', 'information_schema')
    LOOP
        EXECUTE format('ALTER SEQUENCE %I.%I OWNER TO m4_schema_owner', obj.schemaname, obj.seqname);
    END LOOP;
END $$;

-- 4. Database-level & role-level read-only defaults + timeouts.
ALTER DATABASE m4_company SET default_transaction_read_only = on;
ALTER ROLE m4_readonly SET default_transaction_read_only = on;
ALTER ROLE m4_readonly SET statement_timeout = '10s';
ALTER ROLE m4_readonly SET lock_timeout = '2s';
ALTER ROLE m4_readonly SET idle_in_transaction_session_timeout = '15s';

-- 5. Revoke create/temp/write privileges from PUBLIC and m4_readonly.
REVOKE CREATE, TEMP ON DATABASE m4_company FROM PUBLIC;
REVOKE CREATE, TEMP ON DATABASE m4_company FROM m4_readonly;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM m4_readonly;

GRANT CONNECT ON DATABASE m4_company TO m4_readonly;
GRANT USAGE ON SCHEMA public TO m4_readonly;

REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM m4_readonly;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM m4_readonly;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO m4_readonly;

ALTER DEFAULT PRIVILEGES FOR ROLE m4_schema_owner IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE m4_schema_owner IN SCHEMA public REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE m4_schema_owner IN SCHEMA public GRANT SELECT ON TABLES TO m4_readonly;
