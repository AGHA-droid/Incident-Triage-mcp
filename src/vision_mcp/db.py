from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool

from vision_mcp.config import Settings


class VisionDatabasePools:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self.ro_pool = AsyncConnectionPool(
            conninfo=settings.database_url_ro,
            min_size=settings.pool_min_size,
            max_size=settings.pool_max_size,
            open=False,
            kwargs={"row_factory": dict_row, "autocommit": False},
        )
        self.rw_pool = AsyncConnectionPool(
            conninfo=settings.database_url_rw,
            min_size=settings.pool_min_size,
            max_size=settings.pool_max_size,
            open=False,
            kwargs={"row_factory": dict_row, "autocommit": False},
        )

    async def open(self) -> None:
        await self.ro_pool.open()
        await self.rw_pool.open()

    async def close(self) -> None:
        await self.ro_pool.close()
        await self.rw_pool.close()

    async def get_evidence_record(self, evidence_id: UUID) -> dict[str, Any] | None:
        sql = """
            SELECT evidence_id, clip_id, camera_id, frame_index, frame_ts_ms,
                   frame_sha256, artifact_uri, detections_json, ocr_snippets_json,
                   redacted_approved, incident_id, created_at
            FROM vision.evidence_records
            WHERE evidence_id = %s
        """
        async with self.ro_pool.connection() as conn:
            async with conn.transaction():
                await conn.execute("SET LOCAL transaction_read_only = on")
                await conn.execute("SET LOCAL statement_timeout = '5s'")
                cur = await conn.execute(sql, (str(evidence_id),))
                return await cur.fetchone()

    async def query_audit_logs(self, incident_id: str, limit: int = 50) -> list[dict[str, Any]]:
        sql = """
            SELECT audit_id, action, actor, incident_id, camera_id,
                   frame_sha256, reason, payload_json, created_at
            FROM vision.audit_logs
            WHERE incident_id = %s
            ORDER BY created_at DESC, audit_id DESC
            LIMIT %s
        """
        async with self.ro_pool.connection() as conn:
            async with conn.transaction():
                await conn.execute("SET LOCAL transaction_read_only = on")
                await conn.execute("SET LOCAL statement_timeout = '5s'")
                cur = await conn.execute(sql, (incident_id, limit))
                return list(await cur.fetchall())

    async def attach_evidence_atomic(
        self,
        *,
        evidence_id: UUID,
        frame_sha256: str,
        actor: str,
        incident_id: str,
        reason: str,
        approve_redaction: bool = True,
    ) -> dict[str, Any]:
        update_sql = """
            UPDATE vision.evidence_records
            SET incident_id = %s,
                redacted_approved = %s
            WHERE evidence_id = %s AND frame_sha256 = %s
            RETURNING evidence_id, camera_id, frame_sha256, incident_id, redacted_approved
        """
        audit_sql = """
            INSERT INTO vision.audit_logs
                (action, actor, incident_id, camera_id, frame_sha256, reason, payload_json)
            VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
            RETURNING audit_id, created_at
        """
        async with self.rw_pool.connection() as conn:
            async with conn.transaction():
                await conn.execute("SET LOCAL statement_timeout = '10s'")
                cur = await conn.execute(
                    update_sql, (incident_id, approve_redaction, str(evidence_id), frame_sha256)
                )
                row = await cur.fetchone()
                if not row:
                    raise LookupError(f"Evidence {evidence_id} with matching SHA-256 not found.")
                payload = json.dumps({"evidence_id": str(evidence_id), "redacted_approved": approve_redaction})
                acur = await conn.execute(
                    audit_sql,
                    (
                        "attach_evidence_to_incident",
                        actor,
                        incident_id,
                        row["camera_id"],
                        frame_sha256,
                        reason,
                        payload,
                    ),
                )
                audit_row = await acur.fetchone()
                return {**row, "audit_id": audit_row["audit_id"], "recorded_at": audit_row["created_at"]}

    async def record_escalation_proposal_atomic(
        self,
        *,
        camera_id: str,
        frame_sha256: str,
        actor: str,
        incident_id: str,
        reason: str,
    ) -> dict[str, Any]:
        audit_sql = """
            INSERT INTO vision.audit_logs
                (action, actor, incident_id, camera_id, frame_sha256, reason, payload_json)
            VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
            RETURNING audit_id, created_at
        """
        async with self.rw_pool.connection() as conn:
            async with conn.transaction():
                await conn.execute("SET LOCAL statement_timeout = '10s'")
                payload = json.dumps({"escalation_mode": "proposed_only", "hardware_mutated": False})
                cur = await conn.execute(
                    audit_sql,
                    (
                        "propose_camera_escalation",
                        actor,
                        incident_id,
                        camera_id,
                        frame_sha256,
                        reason,
                        payload,
                    ),
                )
                audit_row = await cur.fetchone()
                return {"audit_id": audit_row["audit_id"], "recorded_at": audit_row["created_at"]}