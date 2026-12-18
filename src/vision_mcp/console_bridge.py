from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable

ASCII_REASON_RE = re.compile(r"^[ -~]{4,512}$")


@dataclass(frozen=True)
class HostContext:
    actor: str
    incident_id: str


class ConsoleApprovalError(PermissionError):
    """Raised when an operator declines or omits [y/N] confirmation."""


class IncidentTriageConsoleBridge:
    """Host-side guardrail adapter for Incident-Triage-Console."""

    def __init__(
        self,
        context: HostContext,
        prompt_fn: Callable[[str], str] = input,
    ) -> None:
        if not context.actor.strip() or not context.incident_id.strip():
            raise ValueError("HostContext requires non-empty actor and incident_id.")
        self._context = context
        self._prompt_fn = prompt_fn

    def prepare_write_args(self, tool_name: str, model_args: dict[str, Any]) -> dict[str, Any]:
        sanitized = {
            k: v for k, v in model_args.items() if k not in {"actor", "incident_id"}
        }
        reason = str(sanitized.get("reason", "")).strip()
        if not ASCII_REASON_RE.match(reason):
            raise ValueError("Audit reason must be 4-512 printable ASCII characters.")

        sanitized["reason"] = reason
        sanitized["actor"] = self._context.actor.strip()
        sanitized["incident_id"] = self._context.incident_id.strip()

        prompt = (
            f"[y/N] Approve mutating MCP action '{tool_name}' "
            f"for incident={sanitized['incident_id']} actor={sanitized['actor']} "
            f"reason='{reason}': "
        )
        answer = self._prompt_fn(prompt).strip().lower()
        if answer not in {"y", "yes"}:
            raise ConsoleApprovalError(f"Operator declined action '{tool_name}'.")
        return sanitized