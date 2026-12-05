-- Idempotent PostgreSQL security hardening script for m4_logistics_test.
-- Must be executed against database m4_logistics_test by a PostgreSQL superuser.
--
-- Usage with psql:
--   psql -U postgres -d postgres -c "CREATE DATABASE m4_logistics_test;"
--   # Create schema & seed data, then lock down permissions:
--   psql -U postgres -d m4_logistics_test -c "SELECT set_config('m4.logistics_readonly_password', '<STRONG_PASSWORD>', false);" -f database/logistics/setup_readonly_role.sql
--
-- Or run the unified pure-Python provisioner without requiring psql on PATH:
--   python -m database.logistics.provision

-- 1. Create dedicated non-login owner role so no login application role owns tables/sequences.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'm4_schema_owner') THEN
        CREATE ROLE m4_schema_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    END IF;
END $$;

-- 2. Create or update dedicated read-only login role for M4 logistics queries.
DO $$
DECLARE
    ro_pass text := coalesce(current_setting('m4.logistics_readonly_password', true), '');
BEGIN
    IF ro_pass = '' THEN
        RAISE EXCEPTION 'Missing setting m4.logistics_readonly_password before configuring m4_logistics_readonly';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'm4_logistics_readonly') THEN
        EXECUTE format(
            'CREATE ROLE m4_logistics_readonly LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
            ro_pass
        );
    ELSE
        EXECUTE format('ALTER ROLE m4_logistics_readonly WITH PASSWORD %L', ro_pass);
    END IF;
END $$;

-- 3. Reassign database, table, and sequence ownership to non-login m4_schema_owner.
ALTER DATABASE m4_logistics_test OWNER TO m4_schema_owner;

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

-- 4. Database-level & role-level read-only defaults and safe timeouts.
ALTER DATABASE m4_logistics_test SET default_transaction_read_only = on;
ALTER ROLE m4_logistics_readonly SET default_transaction_read_only = on;
ALTER ROLE m4_logistics_readonly SET statement_timeout = '10s';
ALTER ROLE m4_logistics_readonly SET lock_timeout = '2s';
ALTER ROLE m4_logistics_readonly SET idle_in_transaction_session_timeout = '15s';

-- 5. Least-privilege access grants: CONNECT + USAGE + SELECT only.
REVOKE ALL ON DATABASE m4_logistics_test FROM PUBLIC;
REVOKE CREATE, TEMP ON DATABASE m4_logistics_test FROM m4_logistics_readonly;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM m4_logistics_readonly;

GRANT CONNECT ON DATABASE m4_logistics_test TO m4_logistics_readonly;
GRANT USAGE ON SCHEMA public TO m4_logistics_readonly;

REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM m4_logistics_readonly;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM m4_logistics_readonly;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO m4_logistics_readonly;

ALTER DEFAULT PRIVILEGES FOR ROLE m4_schema_owner IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE m4_schema_owner IN SCHEMA public REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE m4_schema_owner IN SCHEMA public GRANT SELECT ON TABLES TO m4_logistics_readonly;
