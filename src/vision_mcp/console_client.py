from __future__ import annotations

import asyncio
import os
import sys
from collections.abc import Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from vision_mcp.console_bridge import HostContext, IncidentTriageConsoleBridge


@dataclass(frozen=True)
class ConsoleClientConfig:
    command: str = sys.executable
    args: tuple[str, ...] = ("-m", "vision_mcp.server")
    stderr_log_path: str | None = "logs/console-client-stderr.log"
    log_level: str = "WARNING"


class ConsoleClient:
    """Host-side MCP client for Incident-Triage-Console with mandatory operator gating."""

    def __init__(
        self,
        host_context: HostContext,
        *,
        prompt_fn: Callable[[str], str] = input,
        config: ConsoleClientConfig | None = None,
    ) -> None:
        self.host_context = host_context
        self.config = config or ConsoleClientConfig()
        self.bridge = IncidentTriageConsoleBridge(host_context, prompt_fn=prompt_fn)

    @asynccontextmanager
    async def session(self):
        env = dict(os.environ)
        env.setdefault("VISION_LOG_LEVEL", self.config.log_level)

        params = StdioServerParameters(
            command=self.config.command,
            args=list(self.config.args),
            env=env,
        )

        errlog = (
            open(self.config.stderr_log_path, "a", encoding="utf-8")
            if self.config.stderr_log_path
            else None
        )
        try:
            async with stdio_client(params, errlog=errlog) as (read, write):
                async with ClientSession(read, write) as client_session:
                    await client_session.initialize()
                    yield client_session
        finally:
            if errlog is not None:
                errlog.close()

    async def call_read_tool(self, tool_name: str, arguments: dict[str, Any] | None = None) -> Any:
        async with self.session() as client_session:
            return await client_session.call_tool(tool_name, arguments or {})

    async def read_resource(self, uri: str) -> Any:
        async with self.session() as client_session:
            return await client_session.read_resource(uri)

    async def call_gated_write_tool(
        self,
        tool_name: str,
        model_arguments: dict[str, Any],
    ) -> Any:
        safe_args = self.bridge.prepare_write_args(tool_name, model_arguments)
        async with self.session() as client_session:
            return await client_session.call_tool(tool_name, safe_args)


def ensure_windows_selector_policy() -> None:
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
