CREATE TABLE ulna_radsec_clients (
    name text PRIMARY KEY CHECK (name NOT IN ('', 'unknown')),
    -- A DNS name in the certificate of the client, or `*.` and the rest of one.
    certificate_name text NOT NULL UNIQUE
        CHECK (certificate_name ~ '^(\*\.)?[a-z0-9_-]+(\.[a-z0-9_-]+)*$'),
    -- NULL lets it connect from anywhere.
    address cidr,
    mac_authentication boolean NOT NULL DEFAULT false,
    status_server boolean NOT NULL DEFAULT true
);

CREATE TRIGGER ulna_radsec_clients_changed
    AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON ulna_radsec_clients
    FOR EACH STATEMENT EXECUTE FUNCTION ulna_clients_changed();
