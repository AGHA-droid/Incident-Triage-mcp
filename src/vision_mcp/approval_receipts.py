from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


def canonical_args_sha256(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_file_sha256(path: str | Path, *, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def verify_frame_sha256(media_path: str | Path, expected_sha256: str) -> bool:
    actual = compute_file_sha256(media_path)
    return hmac.compare_digest(actual.lower(), expected_sha256.lower())


@dataclass(frozen=True)
class ApprovalReceipt:
    actor: str
    incident_id: str
    tool_name: str
    args_sha256: str
    nonce: str
    issued_at: int
    expires_at: int
    signature: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "actor": self.actor,
            "incident_id": self.incident_id,
            "tool_name": self.tool_name,
            "args_sha256": self.args_sha256,
            "nonce": self.nonce,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "signature": self.signature,
        }


def _signing_payload(
    *,
    actor: str,
    incident_id: str,
    tool_name: str,
    args_sha256: str,
    nonce: str,
    issued_at: int,
    expires_at: int,
) -> bytes:
    msg = "|".join([
        actor,
        incident_id,
        tool_name,
        args_sha256,
        nonce,
        str(issued_at),
        str(expires_at),
    ])
    return msg.encode("utf-8")


def issue_approval_receipt(
    *,
    secret: bytes,
    actor: str,
    incident_id: str,
    tool_name: str,
    args_payload: dict[str, Any],
    nonce: str,
    ttl_seconds: int = 120,
    now: int | None = None,
) -> ApprovalReceipt:
    issued_at = int(time.time()) if now is None else now
    expires_at = issued_at + ttl_seconds
    args_hash = canonical_args_sha256(args_payload)
    sig = hmac.new(
        secret,
        _signing_payload(
            actor=actor,
            incident_id=incident_id,
            tool_name=tool_name,
            args_sha256=args_hash,
            nonce=nonce,
            issued_at=issued_at,
            expires_at=expires_at,
        ),
        hashlib.sha256,
    ).hexdigest()
    return ApprovalReceipt(
        actor=actor,
        incident_id=incident_id,
        tool_name=tool_name,
        args_sha256=args_hash,
        nonce=nonce,
        issued_at=issued_at,
        expires_at=expires_at,
        signature=sig,
    )


def verify_approval_receipt(
    receipt: ApprovalReceipt,
    *,
    secret: bytes,
    actor: str,
    incident_id: str,
    tool_name: str,
    args_payload: dict[str, Any],
    used_nonces: set[str],
    now: int | None = None,
) -> tuple[bool, str]:
    current = int(time.time()) if now is None else now
    if current > receipt.expires_at:
        return False, "approval receipt expired"
    if receipt.nonce in used_nonces:
        return False, "approval receipt nonce already used"
    if (
        receipt.actor != actor
        or receipt.incident_id != incident_id
        or receipt.tool_name != tool_name
    ):
        return False, "approval receipt context mismatch"

    expected_hash = canonical_args_sha256(args_payload)
    if not hmac.compare_digest(receipt.args_sha256, expected_hash):
        return False, "approval receipt payload mismatch"

    expected_sig = hmac.new(
        secret,
        _signing_payload(
            actor=receipt.actor,
            incident_id=receipt.incident_id,
            tool_name=receipt.tool_name,
            args_sha256=receipt.args_sha256,
            nonce=receipt.nonce,
            issued_at=receipt.issued_at,
            expires_at=receipt.expires_at,
        ),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(receipt.signature, expected_sig):
        return False, "invalid approval receipt signature"

    used_nonces.add(receipt.nonce)
    return True, "ok"
