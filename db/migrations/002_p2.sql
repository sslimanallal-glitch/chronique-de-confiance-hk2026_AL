-- HK 2026 / P2: durable archive outbox, key references and erasure evidence.
-- The organization migration 001_socle.sql is intentionally left unchanged.

ALTER TABLE subject_keys ADD COLUMN IF NOT EXISTS key_ref uuid;
UPDATE subject_keys SET key_ref = gen_random_uuid() WHERE key_ref IS NULL;
ALTER TABLE subject_keys ALTER COLUMN key_ref SET NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS subject_keys_key_ref ON subject_keys (key_ref);

CREATE TABLE IF NOT EXISTS archive_outbox (
    id                  bigserial PRIMARY KEY,
    batch_id            uuid NOT NULL UNIQUE,
    object_key          text NOT NULL UNIQUE,
    archive_bytes       bytea NOT NULL,
    manifest_bytes      bytea NOT NULL,
    archive_sha256      text NOT NULL,
    manifest_sha256     text NOT NULL,
    node_status         jsonb NOT NULL DEFAULT '{"n1":"pending","n2":"pending","n3":"pending"}'::jsonb,
    status              text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','processing','completed')),
    attempts            integer NOT NULL DEFAULT 0,
    last_error          text,
    next_attempt_at     timestamptz NOT NULL DEFAULT now(),
    locked_at           timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS archive_outbox_pending ON archive_outbox (next_attempt_at, created_at) WHERE status <> 'completed';

CREATE TABLE IF NOT EXISTS erasure_proofs (
    id              bigserial PRIMARY KEY,
    subject_pseudo  text NOT NULL,
    key_ref         uuid NOT NULL,
    erased_at       timestamptz NOT NULL DEFAULT now(),
    proof_hash      text NOT NULL UNIQUE,
    details         jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS erasure_proofs_subject ON erasure_proofs (subject_pseudo, erased_at DESC);

CREATE INDEX IF NOT EXISTS events_leaf_hash ON events (leaf_hash);
CREATE INDEX IF NOT EXISTS custody_received_at ON custody (received_at DESC);
CREATE INDEX IF NOT EXISTS audit_log_at ON audit_log (at DESC);

-- Searchable archive index: pseudonymized/minimized only; unlike the hot hypertable,
-- it is retained while the encrypted immutable archive exists.
CREATE TABLE IF NOT EXISTS archive_event_index (
    batch_id        uuid NOT NULL,
    log_id          uuid NOT NULL,
    event_ts        timestamptz NOT NULL,
    leaf_index      integer NOT NULL,
    leaf_hash       text NOT NULL,
    subject_pseudo  text NOT NULL,
    src_ip_pseudo   text NOT NULL,
    dst_ip_pseudo   text NOT NULL,
    actor_pseudo    text NOT NULL,
    action          text NOT NULL,
    status          integer NOT NULL,
    event_type      text NOT NULL,
    content_masked  text NOT NULL,
    PRIMARY KEY (batch_id, log_id)
);
CREATE INDEX IF NOT EXISTS archive_event_index_log_id ON archive_event_index (log_id);
CREATE INDEX IF NOT EXISTS archive_event_index_subject ON archive_event_index (subject_pseudo);
CREATE INDEX IF NOT EXISTS archive_event_index_ips ON archive_event_index (src_ip_pseudo, dst_ip_pseudo);
CREATE INDEX IF NOT EXISTS archive_event_index_leaf ON archive_event_index (leaf_hash);
