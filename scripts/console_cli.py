from __future__ import annotations

import argparse
import asyncio
import json
from typing import Any

from vision_mcp.console_bridge import ConsoleApprovalError, HostContext
from vision_mcp.console_client import ConsoleClient, ensure_windows_selector_policy


def _parse_json_args(raw: str) -> dict[str, Any]:
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("--args-json must be a JSON object.")
    return data


async def run_command(args: argparse.Namespace) -> int:
    ctx = HostContext(actor=args.actor, incident_id=args.incident_id)
    client = ConsoleClient(ctx)

    if args.command == "clips":
        res = await client.call_read_tool("list_clips", {"limit": args.limit})
        print(res.content[0].text if res.content else "{}")
        return 1 if getattr(res, "is_error", False) else 0

    if args.command == "audit":
        res = await client.call_read_tool(
            "query_vision_audit_logs",
            {"incident_id": args.incident_id, "limit": args.limit},
        )
        print(res.content[0].text if res.content else "{}")
        return 1 if getattr(res, "is_error", False) else 0

    if args.command == "escalate":
        model_args = _parse_json_args(args.args_json)
        try:
            res = await client.call_gated_write_tool("propose_camera_escalation", model_args)
        except (ConsoleApprovalError, ValueError) as exc:
            print(json.dumps({"status": "blocked", "error": str(exc)}))
            return 2
        print(res.content[0].text if res.content else "{}")
        return 1 if getattr(res, "is_error", False) else 0

    if args.command == "attach":
        model_args = _parse_json_args(args.args_json)
        try:
            res = await client.call_gated_write_tool("attach_evidence_to_incident", model_args)
        except (ConsoleApprovalError, ValueError) as exc:
            print(json.dumps({"status": "blocked", "error": str(exc)}))
            return 2
        print(res.content[0].text if res.content else "{}")
        return 1 if getattr(res, "is_error", False) else 0

    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Incident-Triage-Console vision CLI")
    parser.add_argument("--actor", required=True)
    parser.add_argument("--incident-id", required=True)

    sub = parser.add_subparsers(dest="command", required=True)

    p_clips = sub.add_parser("clips")
    p_clips.add_argument("--limit", type=int, default=10)

    p_audit = sub.add_parser("audit")
    p_audit.add_argument("--limit", type=int, default=10)

    p_esc = sub.add_parser("escalate")
    p_esc.add_argument("--args-json", required=True)

    p_att = sub.add_parser("attach")
    p_att.add_argument("--args-json", required=True)

    return parser


def main() -> None:
    ensure_windows_selector_policy()
    parser = build_parser()
    args = parser.parse_args()
    raise SystemExit(asyncio.run(run_command(args)))


if __name__ == "__main__":
    main()
