BEGIN;

CREATE SCHEMA IF NOT EXISTS vision;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vision_ro') THEN
        CREATE ROLE vision_ro LOGIN PASSWORD 'CHANGE_ME_RO' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vision_rw') THEN
        CREATE ROLE vision_rw LOGIN PASSWORD 'CHANGE_ME_RW' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
    END IF;

    EXECUTE format('ALTER ROLE vision_ro IN DATABASE %I SET default_transaction_read_only = on', current_database());
    EXECUTE format('ALTER ROLE vision_ro IN DATABASE %I SET statement_timeout = ''5s''', current_database());
    EXECUTE format('ALTER ROLE vision_rw IN DATABASE %I SET statement_timeout = ''10s''', current_database());
END
$$;

CREATE TABLE IF NOT EXISTS vision.clips (
    clip_id         TEXT PRIMARY KEY,
    camera_id       TEXT NOT NULL,
    zone_id         TEXT NOT NULL,
    file_path       TEXT NOT NULL,
    sha256_hex      CHAR(64) NOT NULL,
    started_at      TIMESTAMPTZ NOT NULL,
    duration_sec    DOUBLE PRECISION NOT NULL CHECK (duration_sec >= 0),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS vision.evidence_records (
    evidence_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    clip_id             TEXT NOT NULL REFERENCES vision.clips(clip_id) ON DELETE RESTRICT,
    camera_id           TEXT NOT NULL,
    frame_index         INTEGER NOT NULL CHECK (frame_index >= 0),
    frame_ts_ms         BIGINT NOT NULL CHECK (frame_ts_ms >= 0),
    frame_sha256        CHAR(64) NOT NULL,
    artifact_uri        TEXT NOT NULL,
    detections_json     JSONB NOT NULL DEFAULT '[]'::jsonb,
    ocr_snippets_json   JSONB NOT NULL DEFAULT '[]'::jsonb,
    redacted_approved   BOOLEAN NOT NULL DEFAULT FALSE,
    incident_id         TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS vision.audit_logs (
    audit_id        BIGSERIAL PRIMARY KEY,
    action          TEXT NOT NULL,
    actor           TEXT NOT NULL,
    incident_id     TEXT NOT NULL,
    camera_id       TEXT NOT NULL,
    frame_sha256    CHAR(64) NOT NULL,
    reason          TEXT NOT NULL CHECK (length(reason) BETWEEN 4 AND 512 AND reason ~ '^[ -~]+$'),
    payload_json    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION vision.prevent_audit_mutation()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'vision.audit_logs is append-only';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_no_update ON vision.audit_logs;
CREATE TRIGGER trg_audit_no_update
    BEFORE UPDATE OR DELETE ON vision.audit_logs
    FOR EACH STATEMENT EXECUTE FUNCTION vision.prevent_audit_mutation();

CREATE INDEX IF NOT EXISTS idx_evidence_incident ON vision.evidence_records (incident_id);
CREATE INDEX IF NOT EXISTS idx_audit_incident_time ON vision.audit_logs (incident_id, created_at DESC);

REVOKE ALL ON SCHEMA vision FROM PUBLIC;
GRANT USAGE ON SCHEMA vision TO vision_ro, vision_rw;

GRANT SELECT ON ALL TABLES IN SCHEMA vision TO vision_ro;
GRANT SELECT, INSERT ON vision.clips, vision.evidence_records, vision.audit_logs TO vision_rw;
GRANT UPDATE (redacted_approved, incident_id) ON vision.evidence_records TO vision_rw;
GRANT USAGE, SELECT ON SEQUENCE vision.audit_logs_audit_id_seq TO vision_rw;

ALTER DEFAULT PRIVILEGES IN SCHEMA vision GRANT SELECT ON TABLES TO vision_ro;
ALTER DEFAULT PRIVILEGES IN SCHEMA vision GRANT SELECT, INSERT ON TABLES TO vision_rw;

COMMIT;