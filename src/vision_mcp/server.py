from __future__ import annotations

from contextlib import asynccontextmanager
import json
import logging
import os
from pathlib import Path
import re
import sys
from typing import Annotated, Any
from uuid import UUID

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from vision_mcp.config import Settings
from vision_mcp.db import VisionDatabasePools
from vision_mcp.schemas import AuditWriteResult
from vision_mcp.vision_pipeline import extract_keyframes_metadata

logging.basicConfig(
    level=os.getenv("VISION_LOG_LEVEL", "WARNING"),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("vision_triage_mcp")

ASCII_REASON_RE = re.compile(r"^[ -~]{4,512}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

REPO_ROOT = Path(__file__).resolve().parents[2]
RESOURCES_DIR = REPO_ROOT / "resources"

_pools: VisionDatabasePools | None = None
_settings: Settings | None = None


@asynccontextmanager
async def app_lifespan(_server: MCPServer):
    global _pools, _settings
    _settings = Settings.from_env()
    _pools = VisionDatabasePools(_settings)
    await _pools.open()
    try:
        yield
    finally:
        await _pools.close()
        _pools = None


mcp = MCPServer("vision-triage-mcp", lifespan=app_lifespan)


def _require_pools() -> VisionDatabasePools:
    if _pools is None:
        raise ToolError("Database pools are not initialized.")
    return _pools


def _require_host_context(actor: str | None, incident_id: str | None) -> tuple[str, str]:
    if not actor or not actor.strip():
        raise ToolError("Missing host-injected actor identity.")
    if not incident_id or not incident_id.strip():
        raise ToolError("Missing host-injected incident_id.")
    return actor.strip(), incident_id.strip()


def _require_sha256(digest: str) -> str:
    normalized = digest.strip().lower()
    if not SHA256_RE.match(normalized):
        raise ToolError("Invalid frame_sha256: expected 64-character hex digest.")
    return normalized


def _require_ascii_reason(reason: str) -> str:
    cleaned = reason.strip()
    if not ASCII_REASON_RE.match(cleaned):
        raise ToolError("Invalid audit reason: must be 4-512 printable ASCII characters.")
    return cleaned


@mcp.resource("vision://zones")
def read_camera_zones() -> str:
    path = RESOURCES_DIR / "camera_zones.json"
    return path.read_text(encoding="utf-8") if path.exists() else json.dumps({"zones": []})


@mcp.resource("vision://runbooks/triage")
def read_triage_runbook() -> str:
    path = RESOURCES_DIR / "triage_runbook.md"
    return path.read_text(encoding="utf-8") if path.exists() else "# Triage Runbook"


@mcp.tool()
async def list_clips(
    zone_id: Annotated[str | None, Field(default=None)] = None,
    limit: Annotated[int, Field(default=20, ge=1, le=200)] = 20,
) -> dict[str, Any]:
    """List recorded local video clips available for triage."""
    clips_dir = (_settings.clips_dir if _settings else REPO_ROOT / "data" / "clips")
    if not clips_dir.exists():
        return {"zone_filter": zone_id, "clips": []}
    files = sorted(
        p for p in clips_dir.iterdir() if p.is_file() and p.suffix.lower() in {".mp4", ".mkv", ".avi"}
    )[:limit]
    return {
        "zone_filter": zone_id,
        "clips": [{"clip_id": p.stem, "file_name": p.name, "size_bytes": p.stat().st_size} for p in files],
    }


@mcp.tool()
async def sample_keyframes(
    clip_path: Annotated[str, Field(description="Path to a local recorded video clip")],
    stride_sec: Annotated[float, Field(default=2.0, ge=0.2, le=60.0)] = 2.0,
    max_frames: Annotated[int, Field(default=8, ge=1, le=32)] = 8,
) -> dict[str, Any]:
    """Sample keyframes and return SHA-256 metadata without embedding raw frames."""
    resolved = Path(clip_path).resolve()
    if not resolved.exists() or not resolved.is_file():
        raise ToolError(f"Clip not found: {clip_path}")
    try:
        frames = extract_keyframes_metadata(resolved, stride_sec=stride_sec, max_frames=max_frames)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc
    return {"clip_id": resolved.stem, "frame_count": len(frames), "frames": frames}


@mcp.tool()
async def get_evidence_record(
    evidence_id: Annotated[str, Field(description="UUID of stored evidence record")],
) -> dict[str, Any]:
    """Fetch a stored evidence record using the read-only PostgreSQL 19 pool."""
    try:
        parsed_id = UUID(evidence_id)
    except ValueError as exc:
        raise ToolError(f"Invalid evidence_id UUID: {evidence_id}") from exc
    row = await _require_pools().get_evidence_record(parsed_id)
    if not row:
        raise ToolError(f"Evidence record not found: {evidence_id}")
    return {k: (str(v) if isinstance(v, UUID) else v.isoformat() if hasattr(v, "isoformat") else v) for k, v in row.items()}


@mcp.tool()
async def query_vision_audit_logs(
    incident_id: Annotated[str, Field(description="Incident ID to query")],
    limit: Annotated[int, Field(default=50, ge=1, le=200)] = 50,
) -> dict[str, Any]:
    """Query append-only vision audit logs for an incident using vision_ro."""
    rows = await _require_pools().query_audit_logs(incident_id.strip(), limit=limit)
    entries = [
        {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in r.items()}
        for r in rows
    ]
    return {"incident_id": incident_id.strip(), "entries": entries}


@mcp.tool()
async def attach_evidence_to_incident(
    evidence_id: Annotated[str, Field(description="UUID of evidence record")],
    frame_sha256: Annotated[str, Field(description="SHA-256 hex digest of frame")],
    reason: Annotated[str, Field(description="Printable ASCII audit reason")],
    actor: Annotated[str | None, Field(default=None)] = None,
    incident_id: Annotated[str | None, Field(default=None)] = None,
    approve_redaction: Annotated[bool, Field(default=True)] = True,
) -> AuditWriteResult:
    """Atomically attach evidence to an incident and append to vision.audit_logs."""
    valid_actor, valid_incident = _require_host_context(actor, incident_id)
    valid_hash = _require_sha256(frame_sha256)
    valid_reason = _require_ascii_reason(reason)
    try:
        parsed_id = UUID(evidence_id)
        result = await _require_pools().attach_evidence_atomic(
            evidence_id=parsed_id,
            frame_sha256=valid_hash,
            actor=valid_actor,
            incident_id=valid_incident,
            reason=valid_reason,
            approve_redaction=approve_redaction,
        )
    except (ValueError, LookupError) as exc:
        raise ToolError(str(exc)) from exc
    return AuditWriteResult(
        status="attached",
        action="attach_evidence_to_incident",
        actor=valid_actor,
        incident_id=valid_incident,
        frame_sha256=valid_hash,
        reason=valid_reason,
        audit_id=result["audit_id"],
    )


@mcp.tool()
async def propose_camera_escalation(
    camera_id: Annotated[str, Field(description="Target camera ID")],
    frame_sha256: Annotated[str, Field(description="SHA-256 hex digest supporting escalation")],
    reason: Annotated[str, Field(description="Printable ASCII audit reason")],
    actor: Annotated[str | None, Field(default=None)] = None,
    incident_id: Annotated[str | None, Field(default=None)] = None,
) -> AuditWriteResult:
    """Atomically record a proposed camera escalation in vision.audit_logs."""
    valid_actor, valid_incident = _require_host_context(actor, incident_id)
    valid_hash = _require_sha256(frame_sha256)
    valid_reason = _require_ascii_reason(reason)
    result = await _require_pools().record_escalation_proposal_atomic(
        camera_id=camera_id.strip(),
        frame_sha256=valid_hash,
        actor=valid_actor,
        incident_id=valid_incident,
        reason=valid_reason,
    )
    return AuditWriteResult(
        status="proposed_pending_operator_approval",
        action=f"propose_camera_escalation:{camera_id.strip()}",
        actor=valid_actor,
        incident_id=valid_incident,
        frame_sha256=valid_hash,
        reason=valid_reason,
        audit_id=result["audit_id"],
    )


def main() -> None:
    if sys.platform == "win32":
        import asyncio
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()