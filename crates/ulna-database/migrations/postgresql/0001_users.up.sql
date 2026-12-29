CREATE TABLE ulna_users (
    -- As devices send it. Case matters.
    name          text PRIMARY KEY CHECK (octet_length(name) BETWEEN 1 AND 253),
    -- Exactly one of these:
    password_hash text,  -- from `ulna hash-password`: best
    nt_hash       text,  -- from `ulna hash-password --nt`: for PEAP and MS-CHAP-V2
    password      text,  -- in cleartext: for CHAP and EAP-MD5
    CHECK (num_nonnulls(password_hash, nt_hash, password) = 1)
);
