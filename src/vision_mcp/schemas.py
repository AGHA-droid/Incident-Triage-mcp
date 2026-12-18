from __future__ import annotations

import re
from pydantic import BaseModel, ConfigDict, Field, field_validator

ASCII_REASON_RE = re.compile(r"^[ -~]{4,512}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class AuditWriteResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    action: str
    actor: str
    incident_id: str
    frame_sha256: str
    reason: str
    audit_id: int | None = None


class TriageReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    risk_level: str = Field(pattern="^(low|medium|high|critical)$")
    summary: str = Field(min_length=1, max_length=1000)
    hashes_reviewed: list[str] = Field(min_length=1)

    @field_validator("hashes_reviewed")
    @classmethod
    def validate_hashes(cls, values: list[str]) -> list[str]:
        normalized = [v.strip().lower() for v in values]
        if any(not SHA256_RE.match(v) for v in normalized):
            raise ValueError("All hashes_reviewed entries must be 64-char hex SHA-256 digests.")
        return normalized