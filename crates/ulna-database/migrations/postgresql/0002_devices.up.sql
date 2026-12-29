-- For MAC authentication.
CREATE TABLE ulna_devices (
    mac text PRIMARY KEY CHECK (mac ~ '^[0-9a-f]{2}(:[0-9a-f]{2}){5}$')
);
