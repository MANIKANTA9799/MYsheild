import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast

import pytest
from mcp import Client, types

from myshield.audit import AuditSink
from myshield.config import load_config
from myshield.gateway import Gateway
from myshield.mock_server import TOOLS


class InMemoryRegistryGateway(Gateway):
    async def registry(self, client: Client) -> list[types.Tool]:
        return TOOLS


class WaitingClient:
    def __init__(self) -> None:
        self.started = asyncio.Event()

    async def call_tool(
        self, name: str, arguments: dict[str, str], read_timeout_seconds: float | None = None
    ) -> types.CallToolResult:
        self.started.set()
        await asyncio.Event().wait()
        return types.CallToolResult(content=[])


def test_cancelled_dispatch_records_unknown(tmp_path: Path) -> None:
    config = load_config(Path(__file__).resolve().parents[2] / "examples" / "gateway.json")
    config.grants[0].expires_at = datetime.now(UTC) + timedelta(hours=1)
    audit = tmp_path / "audit.jsonl"
    gateway = InMemoryRegistryGateway(config, AuditSink(audit))

    async def exercise() -> None:
        client = WaitingClient()
        params = types.CallToolRequestParams(
            name="demo__read_document", arguments={"document": "notes"}
        )
        task = asyncio.create_task(gateway.call_tool(cast(Client, client), params))
        await asyncio.wait_for(client.started.wait(), timeout=2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(exercise())
    events = [json.loads(line) for line in audit.read_text().splitlines()]
    assert events[-1]["reason"] == "cancelled"
    assert events[-1]["outcome"] == "unknown"
