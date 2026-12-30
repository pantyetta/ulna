CREATE TABLE administrators (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL UNIQUE CHECK (name <> ''),
    password_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE logins (
    token_sha256 bytea PRIMARY KEY,
    administrator integer NOT NULL REFERENCES administrators ON DELETE CASCADE,
    started_at timestamptz NOT NULL DEFAULT now(),
    used_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX logins_administrator ON logins (administrator);

CREATE TABLE login_attempts (
    name text NOT NULL,
    address text NOT NULL,
    at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX login_attempts_who ON login_attempts (name, address);
CREATE INDEX login_attempts_at ON login_attempts (at);

-- Names, not references: what someone did stays after they are gone.
CREATE TABLE actions (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at timestamptz NOT NULL DEFAULT now(),
    administrator text NOT NULL,
    address text NOT NULL,
    action text NOT NULL,
    kind text NOT NULL,
    name text NOT NULL,
    fields text[] NOT NULL,
    -- 'ok' or the code of an error. NULL: nobody knows how it ended.
    result text
);
CREATE INDEX actions_administrator ON actions (administrator, id);
