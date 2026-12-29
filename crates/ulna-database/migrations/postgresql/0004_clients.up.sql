CREATE TABLE ulna_clients (
    name text PRIMARY KEY CHECK (name NOT IN ('', 'unknown')),
    address cidr NOT NULL UNIQUE,
    -- From `ulna encrypt-secret`; bound to the name.
    secret text NOT NULL CHECK (secret LIKE 'v1:%'),
    require_message_authenticator boolean NOT NULL DEFAULT true,
    mac_authentication boolean NOT NULL DEFAULT false,
    status_server boolean NOT NULL DEFAULT true
);

-- One row, whose number tells servers that they must read the clients again.
CREATE TABLE ulna_clients_version (
    only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    version bigint NOT NULL
);
INSERT INTO ulna_clients_version (version) VALUES (0);

-- Follows the clock, so that a database restored from a backup does not reach
-- a number again that stood for other clients.
CREATE FUNCTION ulna_clients_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    EXECUTE format(
        'UPDATE %I.ulna_clients_version SET version =
             greatest(version + 1, (extract(epoch FROM clock_timestamp()) * 1000000)::bigint)',
        TG_TABLE_SCHEMA
    );
    RETURN NULL;
END $$;

CREATE TRIGGER ulna_clients_changed
    AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON ulna_clients
    FOR EACH STATEMENT EXECUTE FUNCTION ulna_clients_changed();
