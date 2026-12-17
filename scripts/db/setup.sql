-- Tide's roles, database and access, run by a superuser; safe to run again (see the README).

\set ON_ERROR_STOP on
SET client_min_messages = warning;

SELECT NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tide_owner')    AS need_owner,
       NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tide_migrator') AS need_migrator,
       NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tide_app')      AS need_app,
       NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tide_reader')   AS need_reader,
       NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'tide_db')    AS need_db,
       current_setting('is_superuser') = 'on' AS is_superuser
\gset

-- 1. Preconditions, before anything changes.

\if :is_superuser
\else
DO $$ BEGIN RAISE EXCEPTION 'Run this as a superuser.'; END $$;
\endif

\if :need_migrator
\if :{?migrator_password}
\else
DO $$ BEGIN RAISE EXCEPTION 'tide_migrator doesn''t exist: pass its password with -v migrator_password=... Nothing was changed.'; END $$;
\endif
\endif

\if :need_app
\if :{?app_password}
\else
DO $$ BEGIN RAISE EXCEPTION 'tide_app doesn''t exist: pass its password with -v app_password=... Nothing was changed.'; END $$;
\endif
\endif

\if :need_reader
\if :{?reader_password}
\else
DO $$ BEGIN RAISE EXCEPTION 'tide_reader doesn''t exist: pass its password with -v reader_password=... Nothing was changed.'; END $$;
\endif
\endif

-- 2. Roles.

\if :need_owner
\echo 'Creating tide_owner'
CREATE ROLE tide_owner NOLOGIN;
\else
-- Nothing logs in as the owner; its old password (if any) goes too.
ALTER ROLE tide_owner NOLOGIN PASSWORD NULL;
\endif

\if :need_migrator
\echo 'Creating tide_migrator'
CREATE ROLE tide_migrator LOGIN PASSWORD :'migrator_password';
\else
ALTER ROLE tide_migrator LOGIN;
\endif

\if :need_app
\echo 'Creating tide_app'
CREATE ROLE tide_app LOGIN PASSWORD :'app_password';
\else
ALTER ROLE tide_app LOGIN;
\endif

\if :need_reader
\echo 'Creating tide_reader'
CREATE ROLE tide_reader LOGIN PASSWORD :'reader_password';
\else
ALTER ROLE tide_reader LOGIN;
\endif

-- The migrator acts as the owner, so what the migrations create belongs to tide_owner.
GRANT tide_owner TO tide_migrator;
ALTER ROLE tide_migrator SET role = 'tide_owner';

-- 3. The database.

\if :need_db
\echo 'Creating tide_db'
CREATE DATABASE tide_db OWNER tide_owner;
\else
ALTER DATABASE tide_db OWNER TO tide_owner;
\endif

REVOKE ALL ON DATABASE tide_db FROM PUBLIC;
GRANT CONNECT ON DATABASE tide_db TO tide_migrator, tide_app, tide_reader;
-- tide rebuild compares before and after in temporary tables.
GRANT TEMPORARY ON DATABASE tide_db TO tide_app;

-- 4. Inside the database: the schema belongs to the owner, and nobody may create in public.

\connect tide_db
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'tide') THEN
    ALTER SCHEMA tide OWNER TO tide_owner;
  END IF;
END $$;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

\echo
\echo 'Done. Check: every row below matches its "want".'
\echo
\connect postgres
SELECT r.rolname AS role, r.rolcanlogin AS can_login,
       coalesce((SELECT string_agg(b.rolname, ', ') FROM pg_auth_members m JOIN pg_roles b ON b.oid = m.roleid
                  WHERE m.member = r.oid), '') AS member_of,
       coalesce(array_to_string(r.rolconfig, '; '), '') AS settings,
       CASE r.rolname
         WHEN 'tide_owner'    THEN 'NOLOGIN'
         WHEN 'tide_migrator' THEN 'LOGIN, member of tide_owner, role=tide_owner'
         ELSE 'LOGIN'
       END AS want
  FROM pg_roles r
 WHERE r.rolname IN ('tide_owner', 'tide_migrator', 'tide_app', 'tide_reader')
 ORDER BY r.rolname;
SELECT datname AS database, pg_get_userbyid(datdba) AS owner, array_to_string(datacl, ' ') AS access,
       'owner tide_owner; c (connect) for migrator, app, reader; T (temporary) for app' AS want
  FROM pg_database WHERE datname = 'tide_db';
