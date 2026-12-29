-- One row for each connection that a NAS reported (RADIUS Accounting).
CREATE TABLE ulna_sessions (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- The name of the client, and what the NAS calls itself.
    client text NOT NULL,
    nas text NOT NULL,
    session_id text NOT NULL,
    multi_session_id text,
    user_name text,
    calling_station text,
    called_station text,
    nas_port text,
    framed_ip text,
    started_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    -- NULL while the connection lasts.
    stopped_at timestamptz,
    duration_seconds bigint,
    -- As the NAS sees it: input is what the user sent.
    input_octets bigint,
    output_octets bigint,
    input_packets bigint,
    output_packets bigint,
    terminate_cause text
);
CREATE INDEX ulna_sessions_same ON ulna_sessions (client, nas, session_id, id DESC);
CREATE INDEX ulna_sessions_open ON ulna_sessions (client, nas) WHERE stopped_at IS NULL;
CREATE INDEX ulna_sessions_user ON ulna_sessions (user_name, id DESC);
CREATE INDEX ulna_sessions_station ON ulna_sessions (calling_station, id DESC);
CREATE INDEX ulna_sessions_age ON ulna_sessions (coalesce(stopped_at, updated_at));
