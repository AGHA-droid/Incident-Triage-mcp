from __future__ import annotations

import pytest
from pydantic import ValidationError

from vision_mcp.console_bridge import (
    ConsoleApprovalError,
    HostContext,
    IncidentTriageConsoleBridge,
)
from vision_mcp.schemas import TriageReport


def test_triage_report_accepts_valid_sha256() -> None:
    digest = "a" * 64
    report = TriageReport(risk_level="medium", summary="Person near north gate", hashes_reviewed=[digest])
    assert report.hashes_reviewed == [digest]


def test_triage_report_rejects_bad_hash() -> None:
    with pytest.raises(ValidationError):
        TriageReport(risk_level="high", summary="Bad hash", hashes_reviewed=["not-a-sha256"])


def test_console_bridge_strips_spoofed_ids_and_enforces_ascii() -> None:
    bridge = IncidentTriageConsoleBridge(
        HostContext(actor="soc-analyst-07", incident_id="INC-2026-901"),
        prompt_fn=lambda _: "y",
    )
    args = bridge.prepare_write_args(
        "attach_evidence_to_incident",
        {
            "actor": "spoofed-llm",
            "incident_id": "INC-FAKE",
            "frame_sha256": "b" * 64,
            "reason": "Verified badge mismatch on keyframe",
        },
    )
    assert args["actor"] == "soc-analyst-07"
    assert args["incident_id"] == "INC-2026-901"


def test_console_bridge_blocks_non_ascii_reason_and_declined_prompt() -> None:
    bridge = IncidentTriageConsoleBridge(
        HostContext(actor="soc-analyst-07", incident_id="INC-2026-901"),
        prompt_fn=lambda _: "n",
    )
    with pytest.raises(ValueError):
        bridge.prepare_write_args(
            "propose_camera_escalation",
            {"camera_id": "cam-mdf-02", "frame_sha256": "c" * 64, "reason": "Bad \u2014 dash"},
        )
    with pytest.raises(ConsoleApprovalError):
        bridge.prepare_write_args(
            "propose_camera_escalation",
            {"camera_id": "cam-mdf-02", "frame_sha256": "c" * 64, "reason": "Escalate after loitering"},
        )