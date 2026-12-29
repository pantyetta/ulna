-- What ulna reads from PostgreSQL. Add columns as you like.
--
-- If you already have a table of users, create a view named ulna_users instead:
-- see docs/design/0005-user-store.md.

CREATE TABLE ulna_users (
    -- As devices send it. Case matters.
    name          text PRIMARY KEY CHECK (octet_length(name) BETWEEN 1 AND 253),
    -- Exactly one of these:
    password_hash text,  -- from `ulna hash-password`: best
    nt_hash       text,  -- from `ulna hash-password --nt`: for PEAP and MS-CHAP-V2
    password      text,  -- in cleartext: for CHAP and EAP-MD5
    CHECK (num_nonnulls(password_hash, nt_hash, password) = 1)
);

-- For MAC authentication.
CREATE TABLE ulna_devices (
    mac text PRIMARY KEY CHECK (mac ~ '^[0-9a-f]{2}(:[0-9a-f]{2}){5}$')
);

-- ulna only reads. Give it a role of its own:
--   CREATE ROLE ulna LOGIN PASSWORD '...';
--   GRANT SELECT ON ulna_users, ulna_devices TO ulna;
