BEGIN;

CREATE TABLE IF NOT EXISTS vision.approval_receipt_nonces (
    nonce text PRIMARY KEY,
    actor text NOT NULL,
    incident_id text NOT NULL,
    tool_name text NOT NULL,
    args_sha256 text NOT NULL,
    expires_at bigint NOT NULL,
    consumed_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS ix_approval_receipt_nonces_expires_at
    ON vision.approval_receipt_nonces (expires_at);

COMMIT;
