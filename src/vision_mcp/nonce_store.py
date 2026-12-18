from __future__ import annotations

from dataclasses import dataclass

import psycopg


@dataclass(frozen=True)
class PostgresNonceStore:
    dsn: str

    def claim_nonce(
        self,
        *,
        nonce: str,
        actor: str,
        incident_id: str,
        tool_name: str,
        args_sha256: str,
        expires_at: int,
    ) -> bool:
        """Atomically claim a receipt nonce. Returns True on first use, False on replay."""
        sql = """
        INSERT INTO vision.approval_receipt_nonces (
            nonce, actor, incident_id, tool_name, args_sha256, expires_at
        )
        VALUES (%s, %s, %s, %s, %s, %s)
        ON CONFLICT (nonce) DO NOTHING
        RETURNING nonce;
        """
        with psycopg.connect(self.dsn) as conn:
            row = conn.execute(
                sql,
                (nonce, actor, incident_id, tool_name, args_sha256, expires_at),
            ).fetchone()
            conn.commit()
        return row is not None
