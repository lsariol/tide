-- What tide_app and tide_reader may do. tide_reader never reads observation_ips.

-- +goose Up

GRANT USAGE ON SCHEMA tide TO tide_app, tide_reader;

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA tide TO tide_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA tide TO tide_app;

GRANT SELECT ON ALL TABLES IN SCHEMA tide TO tide_reader;
REVOKE ALL ON tide.observation_ips FROM tide_reader;
REVOKE ALL ON tide.suppressions FROM tide_reader;

-- Tables later migrations add: the app may write them; the reader gets them by an explicit grant.
ALTER DEFAULT PRIVILEGES FOR ROLE tide_owner IN SCHEMA tide
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO tide_app;
ALTER DEFAULT PRIVILEGES FOR ROLE tide_owner IN SCHEMA tide
    GRANT USAGE, SELECT ON SEQUENCES TO tide_app;

REVOKE INSERT, UPDATE, DELETE ON tide.goose_db_version FROM tide_app;
