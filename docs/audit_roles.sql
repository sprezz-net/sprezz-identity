-- Database roles for the audit trail (docs/architecture_blueprint.md section 8.12.4).
--
-- Run once as a database superuser, before the first start of a node that uses these roles:
--
--   psql -v database=sprezz -v owner_role=sprezz_owner -v owner_password="'...'" \
--        -v server_role=sprezz_user -v server_password="'...'" -f docs/audit_roles.sql
--
-- The server connects as the server role (DATABASE_URL, or POSTGRES_HOST, _USER, _PASSWORD, ...). The owner role is
-- DATABASE_OWNER_URL, or POSTGRES_OWNER_USER and POSTGRES_OWNER_PASSWORD on top of the server connection: it owns
-- the tables, so the migrations run as it (at the start of every node), and it creates and drops the audit partitions.
--
-- What it achieves: the server role can add events to the audit trail and read them, and nothing else. It cannot update,
-- delete or truncate a row and cannot create or drop a partition, so a compromised server cannot erase what it did. Keep
-- the connection string of the owner role out of reach of whatever serves requests.

CREATE ROLE :owner_role LOGIN PASSWORD :owner_password;
CREATE ROLE :server_role LOGIN PASSWORD :server_password;

ALTER DATABASE :database OWNER TO :owner_role;
\connect :database
ALTER SCHEMA public OWNER TO :owner_role;
GRANT CONNECT ON DATABASE :database TO :server_role;
GRANT USAGE ON SCHEMA public TO :server_role;

-- What the owner creates from now on (the migrations) is open to the server role for what the application does...
ALTER DEFAULT PRIVILEGES FOR ROLE :owner_role IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO :server_role;
ALTER DEFAULT PRIVILEGES FOR ROLE :owner_role IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO :server_role;
ALTER DEFAULT PRIVILEGES FOR ROLE :owner_role IN SCHEMA public GRANT EXECUTE ON FUNCTIONS TO :server_role;

-- ...which includes the audit trail, so the trail is closed down by a function the owner runs after the migrations and
-- again whenever partitions were made (the maintenance run does not do it: it has no knowledge of the server role).
-- The server only ever names audit_event_log, but a partition that is written by name must be as closed.
CREATE OR REPLACE FUNCTION close_audit_trail(server_role TEXT) RETURNS void AS $$
DECLARE t record;
BEGIN
    FOR t IN SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = 'public' AND c.relname LIKE 'audit\_event\_log%' AND c.relkind IN ('r', 'p')
    LOOP
        EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON %I FROM %I', t.relname, server_role);
    END LOOP;
END;
$$ LANGUAGE plpgsql;
ALTER FUNCTION close_audit_trail(TEXT) OWNER TO :owner_role;
