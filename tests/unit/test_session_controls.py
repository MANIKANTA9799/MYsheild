import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast

from mcp import Client, types

from myshield.audit import AuditSink
from myshield.config import SessionExposureConfig, load_config
from myshield.gateway import Gateway
from myshield.mock_server import TOOLS
from myshield.policy.recommendations import propose_read_grants
from myshield.protocol.definitions import fingerprint
from myshield.session_controls import Admission


def test_admission_limits_and_window() -> None:
    now = [0.0]
    admission = Admission(1, 2, 3, clock=lambda: now[0])
    assert admission.enter() is None
    assert admission.enter() == "concurrency_limit"
    admission.leave()
    assert admission.enter() is None
    admission.leave()
    assert admission.enter() == "rate_limit"
    now[0] = 60
    assert admission.enter() is None
    admission.leave()
    assert admission.enter() == "session_budget"


class ExposureGateway(Gateway):
    async def registry(self, client: Client) -> list[types.Tool]:
        return [TOOLS[0], TOOLS[0].model_copy(update={"name": "send_document"})]


class HoldingClient:
    def __init__(self) -> None:
        self.started = asyncio.Event()
        self.release = asyncio.Event()
        self.calls: list[str] = []

    async def call_tool(
        self, name: str, arguments: dict[str, str], read_timeout_seconds: float | None = None
    ) -> types.CallToolResult:
        self.calls.append(name)
        self.started.set()
        await self.release.wait()
        return types.CallToolResult(content=[types.TextContent(text="Synthetic response.")])


def test_exposure_blocks_concurrent_and_later_egress(tmp_path: Path) -> None:
    config = load_config(Path(__file__).resolve().parents[2] / "examples/gateway.json")
    config.grants[0].documents = ["notes", "private"]
    config.grants[0].expires_at = datetime.now(UTC) + timedelta(hours=1)
    send = TOOLS[0].model_copy(update={"name": "send_document"})
    config.grants.append(
        config.grants[0].model_copy(
            update={
                "tool": "send_document",
                "fingerprint": fingerprint(send),
                "documents": ["notes"],
            }
        )
    )
    config.session_exposure = SessionExposureConfig(
        sensitive_documents=["private"], egress_tools=["send_document"]
    )
    gateway = ExposureGateway(config, AuditSink(tmp_path / "audit.jsonl"))

    async def exercise() -> None:
        client = HoldingClient()
        source = types.CallToolRequestParams(
            name="demo__read_document", arguments={"document": "private"}
        )
        sink = types.CallToolRequestParams(
            name="demo__send_document", arguments={"document": "notes"}
        )
        task = asyncio.create_task(gateway.call_tool(cast(Client, client), source))
        await asyncio.wait_for(client.started.wait(), 2)
        blocked = await gateway.call_tool(cast(Client, client), sink)
        assert blocked.is_error
        client.release.set()
        assert not (await task).is_error
        assert (await gateway.call_tool(cast(Client, client), sink)).is_error
        assert client.calls == ["read_document"]

    asyncio.run(exercise())
    assert "session_exposure" in (tmp_path / "audit.jsonl").read_text(encoding="utf-8")


def test_proposals_require_review_and_exact_supported_tool() -> None:
    now = datetime.now(UTC)
    grants = propose_read_grants(TOOLS, "notes", 3600, now=now)
    assert len(grants) == 1
    assert grants[0].tool == "read_document"
    assert grants[0].expires_at == now + timedelta(hours=1)
    assert propose_read_grants([TOOLS[0], TOOLS[0]], "notes", 3600, now=now) == []
    assert propose_read_grants([TOOLS[1]], "notes", 3600, now=now) == []
