-- Fails rather than keep authentications waiting behind this one.
SET LOCAL lock_timeout = '2s';
-- Encrypted with the key of the shared secrets, so that every method works. A
-- hash cannot be turned into that: register the users again.
DELETE FROM ulna_users;
ALTER TABLE ulna_users
    DROP COLUMN password_hash,
    DROP COLUMN nt_hash,
    DROP COLUMN password,
    ADD COLUMN encrypted_password text NOT NULL CHECK (encrypted_password LIKE 'v1:%');
