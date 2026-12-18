from __future__ import annotations

import asyncio
import json
import sys

import pytest

from vision_mcp.vlm_guard import BoundedVlmRunner, CircuitBreakerState


@pytest.mark.asyncio
async def test_vlm_guard_times_out_and_opens_circuit() -> None:
    breaker = CircuitBreakerState(failure_threshold=3, reset_timeout_seconds=30.0)
    runner = BoundedVlmRunner(
        max_concurrent=1,
        timeout_seconds=0.05,
        max_retries=1,
        breaker=breaker,
    )

    async def slow_call() -> str:
        await asyncio.sleep(0.5)
        return '{"risk_level":"low"}'

    res1 = await runner.run(slow_call)
    assert res1["ok"] is False
    assert res1["fallback"] == "heuristic_bbox_only"
    assert breaker.consecutive_failures == 2

    res2 = await runner.run(slow_call)
    assert res2["ok"] is False
    assert breaker.open_until > 0.0

    res3 = await runner.run(slow_call)
    assert res3["ok"] is False
    assert res3["error"] == "vlm_circuit_open"


@pytest.mark.asyncio
async def test_stdio_child_crash_recovers_cleanly() -> None:
    crash_script = (
        "import sys; "
        "line = sys.stdin.readline(); "
        "sys.exit(137 if line else 1)"
    )
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        crash_script,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert proc.stdin is not None
    proc.stdin.write(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
    await proc.stdin.drain()
    rc = await proc.wait()
    assert rc != 0

    healthy_script = (
        "import json, sys; "
        "raw = sys.stdin.readline(); "
        "msg = json.loads(raw); "
        "print(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'ok': True}}), flush=True)"
    )
    proc2 = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        healthy_script,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert proc2.stdin is not None and proc2.stdout is not None
    proc2.stdin.write(b'{"jsonrpc":"2.0","id":2,"method":"ping"}\n')
    await proc2.stdin.drain()
    out = await asyncio.wait_for(proc2.stdout.readline(), timeout=3.0)
    await proc2.wait()
    assert json.loads(out)["result"] == {"ok": True}
