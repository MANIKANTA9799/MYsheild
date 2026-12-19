import asyncio
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from mcp import Client, StdioServerParameters

from myshield.mock_server import TOOLS
from myshield.protocol.definitions import fingerprint


def make_config(
    root: Path,
    *,
    drift: bool = False,
    audit_failure: bool = False,
    timeout: float = 10.0,
    drift_file: bool = False,
) -> Path:
    args = ["-m", "myshield.mock_server", "--trace", str(root / "trace.txt")]
    if drift_file:
        args.extend(["--drift-file", str(root / "drift")])
    if drift:
        args.append("--drift")
    config = {
        "principal": "local-developer",
        "server": {"id": "demo", "command": "{python}", "args": args},
        "grants": [
            {
                "tool": "read_document",
                "fingerprint": fingerprint(TOOLS[0]),
                "risk": "read",
                "documents": ["notes", "secret-id", "slow", "oversize"],
                "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
            },
            {
                "tool": "delete_document",
                "fingerprint": fingerprint(TOOLS[1]),
                "risk": "destructive",
                "documents": ["notes"],
                "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
            },
        ],
        "audit_path": "missing/audit.jsonl" if audit_failure else "audit.jsonl",
        "timeout_seconds": timeout,
    }
    path = root / "gateway.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    return path


def gateway_client(config: Path) -> Client:
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "myshield.cli", "serve", "--config", str(config)]
    )
    return Client(params, validate_tool_results=False)


def test_stdio_authorization_and_private_audit(tmp_path: Path) -> None:
    config = make_config(tmp_path)

    async def exercise() -> None:
        async with gateway_client(config) as client:
            listed = await client.list_tools()
            assert [tool.name for tool in listed.tools] == ["demo__read_document"]
            allowed = await client.call_tool("demo__read_document", {"document": "secret-id"})
            assert not allowed.is_error
            for name, arguments in [
                ("demo__delete_document", {"document": "notes"}),
                ("demo__missing", {"document": "notes"}),
                ("demo__read_document", {"document": "../outside"}),
                ("demo__read_document", {"document": "notes", "extra": "private"}),
                ("demo__read_document", {"document": "ungranted"}),
            ]:
                assert (await client.call_tool(name, arguments)).is_error

    asyncio.run(exercise())
    assert (tmp_path / "trace.txt").read_text().splitlines() == ["read_document"]
    audit = (tmp_path / "audit.jsonl").read_text()
    assert "secret-id" not in audit
    assert "private" not in audit
    assert "Synthetic document response" not in audit
    events = [json.loads(line) for line in audit.splitlines()]
    assert len(events) == 7
    assert events[0]["outcome"] == "dispatch_pending"
    assert events[1]["outcome"] == "completed"


def test_changed_definition_never_dispatches(tmp_path: Path) -> None:
    config = make_config(tmp_path, drift=True)

    async def exercise() -> None:
        async with gateway_client(config) as client:
            assert not (await client.list_tools()).tools
            assert (await client.call_tool("demo__read_document", {"document": "notes"})).is_error

    asyncio.run(exercise())
    assert not (tmp_path / "trace.txt").exists()
    assert "stale_definition" in (tmp_path / "audit.jsonl").read_text()


def test_audit_failure_blocks_dispatch(tmp_path: Path) -> None:
    config = make_config(tmp_path, audit_failure=True)

    async def exercise() -> None:
        async with gateway_client(config) as client:
            assert (await client.call_tool("demo__read_document", {"document": "notes"})).is_error

    asyncio.run(exercise())
    assert not (tmp_path / "trace.txt").exists()


def test_timeout_records_unknown_without_retry(tmp_path: Path) -> None:
    config = make_config(tmp_path, timeout=1.0)

    async def exercise() -> None:
        async with gateway_client(config) as client:
            result = await client.call_tool("demo__read_document", {"document": "slow"})
            assert result.is_error

    asyncio.run(exercise())
    assert (tmp_path / "trace.txt").read_text().splitlines() == ["read_document"]
    assert '"outcome":"unknown"' in (tmp_path / "audit.jsonl").read_text()


def test_observed_drift_stays_suspended_after_reversion(tmp_path: Path) -> None:
    config = make_config(tmp_path, drift_file=True)

    async def exercise() -> None:
        async with gateway_client(config) as client:
            assert not (
                await client.call_tool("demo__read_document", {"document": "notes"})
            ).is_error
            marker = tmp_path / "drift"
            marker.write_text("changed")
            assert (await client.call_tool("demo__read_document", {"document": "notes"})).is_error
            marker.unlink()
            assert (await client.call_tool("demo__read_document", {"document": "notes"})).is_error

    asyncio.run(exercise())
    assert (tmp_path / "trace.txt").read_text().splitlines() == ["read_document"]


def test_oversized_response_is_rejected(tmp_path: Path) -> None:
    config = make_config(tmp_path)

    async def exercise() -> None:
        async with gateway_client(config) as client:
            result = await client.call_tool("demo__read_document", {"document": "oversize"})
            assert result.is_error

    asyncio.run(exercise())
    assert (tmp_path / "trace.txt").read_text().splitlines() == ["read_document"]
    assert '"outcome":"response_rejected"' in (tmp_path / "audit.jsonl").read_text()
