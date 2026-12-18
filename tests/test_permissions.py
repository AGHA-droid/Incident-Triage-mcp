from __future__ import annotations

import os
import pytest
import psycopg

pytestmark = pytest.mark.skipif(
    not (os.getenv("DATABASE_URL_RO") and os.getenv("DATABASE_URL_RW")),
    reason="DATABASE_URL_RO and DATABASE_URL_RW required for DB permission split test.",
)


def test_vision_ro_cannot_insert_into_audit_logs() -> None:
    with psycopg.connect(os.environ["DATABASE_URL_RO"], connect_timeout=5) as conn:
        with pytest.raises(psycopg.Error):
            conn.execute(
                """
                INSERT INTO vision.audit_logs
                    (action, actor, incident_id, camera_id, frame_sha256, reason)
                VALUES ('test', 'ro-user', 'INC-1', 'cam-1', %s, 'unauthorized write attempt')
                """,
                ("d" * 64,),
            )


def test_vision_rw_cannot_delete_from_audit_logs() -> None:
    with psycopg.connect(os.environ["DATABASE_URL_RW"], connect_timeout=5) as conn:
        with pytest.raises(psycopg.Error):
            conn.execute("DELETE FROM vision.audit_logs WHERE audit_id = -1")