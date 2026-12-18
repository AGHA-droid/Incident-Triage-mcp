BEGIN;

ALTER TABLE vision.evidence_records
    ADD COLUMN IF NOT EXISTS idempotency_key text;

CREATE UNIQUE INDEX IF NOT EXISTS ux_evidence_records_idempotency_key
    ON vision.evidence_records (idempotency_key)
    WHERE idempotency_key IS NOT NULL;

ALTER TABLE vision.audit_logs
    ADD COLUMN IF NOT EXISTS idempotency_key text,
    ADD COLUMN IF NOT EXISTS prev_entry_hash text,
    ADD COLUMN IF NOT EXISTS entry_hash text;

CREATE UNIQUE INDEX IF NOT EXISTS ux_audit_logs_idempotency_key
    ON vision.audit_logs (idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE OR REPLACE FUNCTION vision.compute_audit_entry_hash()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    last_hash text;
    canonical text;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.incident_id, 0));

    SELECT entry_hash
      INTO last_hash
      FROM vision.audit_logs
     WHERE incident_id = NEW.incident_id
       AND entry_hash IS NOT NULL
     ORDER BY audit_id DESC
     LIMIT 1;

    NEW.prev_entry_hash := COALESCE(last_hash, 'GENESIS');

    canonical := concat_ws(
        '|',
        COALESCE(NEW.incident_id, ''),
        COALESCE(NEW.action, ''),
        COALESCE(NEW.actor, ''),
        COALESCE(NEW.camera_id, ''),
        COALESCE(NEW.frame_sha256, ''),
        COALESCE(NEW.reason, ''),
        COALESCE(NEW.payload_json::text, '{}'),
        COALESCE(NEW.idempotency_key, ''),
        NEW.prev_entry_hash
    );

    NEW.entry_hash := encode(digest(canonical, 'sha256'), 'hex');
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_hash_chain ON vision.audit_logs;
CREATE TRIGGER trg_audit_logs_hash_chain
    BEFORE INSERT ON vision.audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION vision.compute_audit_entry_hash();

CREATE OR REPLACE FUNCTION vision.reject_audit_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'vision.audit_logs is append-only';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON vision.audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
    BEFORE UPDATE OR DELETE ON vision.audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION vision.reject_audit_mutation();

COMMIT;
