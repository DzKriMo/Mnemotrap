-- Everything except the labels can be rebuilt from the event stream.

CREATE TABLE IF NOT EXISTS sessions (
    id            text PRIMARY KEY,
    origin        text NOT NULL,
    started       timestamptz NOT NULL,
    last_seen     timestamptz NOT NULL,
    hosts         text[] NOT NULL,
    action_count  integer NOT NULL,
    score         double precision,
    features      jsonb,
    label         text CHECK (label IN ('true_positive', 'false_positive')),
    labelled_at   timestamptz
);

CREATE TABLE IF NOT EXISTS actions (
    session_id    text NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    sequence      integer NOT NULL,
    time          timestamptz NOT NULL,
    verb          text NOT NULL,
    target        text NOT NULL,
    status        text NOT NULL,
    host          text NOT NULL,
    account       text,
    rule          text NOT NULL,
    raw           text NOT NULL,
    score         double precision,
    features      jsonb,
    -- When the worker first stored the action. Replays do not change it.
    decided       timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (session_id, sequence)
);

CREATE TABLE IF NOT EXISTS coverage (
    outcome text NOT NULL CHECK (outcome IN ('mapped', 'ignored', 'unmapped')),
    kind    text NOT NULL,
    count   bigint NOT NULL,
    example text,
    PRIMARY KEY (outcome, kind)
);
