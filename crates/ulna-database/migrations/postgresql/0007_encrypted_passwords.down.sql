SET LOCAL lock_timeout = '2s';
-- An older ulna cannot read these passwords.
DELETE FROM ulna_users;
ALTER TABLE ulna_users
    DROP COLUMN encrypted_password,
    ADD COLUMN password_hash text,
    ADD COLUMN nt_hash text,
    ADD COLUMN password text,
    ADD CHECK (num_nonnulls(password_hash, nt_hash, password) = 1);
