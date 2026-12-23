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

-- The listed job a session comes from, and the first action that was not part of
-- it. Added later, so that existing databases get the columns too.
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS job text;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS left_job_at integer;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS is_known_job boolean
    GENERATED ALWAYS AS (job IS NOT NULL AND left_job_at IS NULL) STORED;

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

CREATE INDEX IF NOT EXISTS actions_target ON actions (target);
CREATE INDEX IF NOT EXISTS actions_on_decoy ON actions (session_id) WHERE rule = 'decoy-login';

-- The trap. These tables record decisions and commands, which no replay can
-- bring back, so nothing here depends on the rows above.

CREATE TABLE IF NOT EXISTS trap_settings (
    is_only boolean PRIMARY KEY DEFAULT true CHECK (is_only),
    -- off: plant nothing and remove what is there. dry_run: only record what
    -- would be done. on: plant, after approval where the policy asks for it.
    mode    text NOT NULL DEFAULT 'off' CHECK (mode IN ('off', 'dry_run', 'on'))
);
INSERT INTO trap_settings DEFAULT VALUES ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS baits (
    id           text PRIMARY KEY,
    session_id   text NOT NULL,
    host         text NOT NULL,
    account      text NOT NULL,
    password     text NOT NULL,
    file_target  text NOT NULL,
    login_target text NOT NULL,
    state        text NOT NULL CHECK (state IN (
        'dry_run', 'proposed', 'rejected', 'approved', 'sent', 'planted',
        'removing', 'removed', 'failed')),
    changed      timestamptz NOT NULL DEFAULT clock_timestamp(),
    planted      timestamptz,
    UNIQUE (session_id, host)
);

CREATE TABLE IF NOT EXISTS trap_log (
    id      bigserial PRIMARY KEY,
    time    timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor   text NOT NULL CHECK (actor IN ('policy', 'analyst', 'actuator', 'host')),
    event   text NOT NULL,
    bait_id text,
    detail  text
);

-- What Wazuh has been told. Kept apart from the sessions, so that a replay does not
-- report anything twice.
CREATE TABLE IF NOT EXISTS alarms (
    session_id text NOT NULL,
    reason     text NOT NULL CHECK (reason IN (
        'bait_used', 'bait_shared', 'decoy_login', 'left_job')),
    sent       timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (session_id, reason)
);

-- Who read or used which bait, and as which action of their session.
CREATE OR REPLACE VIEW bait_touches AS
    SELECT baits.id AS bait_id, baits.session_id AS owner_id, actions.session_id,
           actions.sequence, actions.time, actions.status,
           CASE WHEN actions.target = baits.file_target THEN 'read' ELSE 'used' END AS kind
    FROM baits JOIN actions ON actions.target IN (baits.file_target, baits.login_target);
