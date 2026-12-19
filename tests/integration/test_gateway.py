import asyncio
import io
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from mcp import Client, StdioServerParameters

from myshield.approvals.cli import main as approval_cli
from myshield.approvals.runtime import ApprovalRuntime, initialize
from myshield.config import load_config
from myshield.mock_server import TOOLS
from myshield.protocol.definitions import fingerprint
from myshield.tasks.cli import main as tasks_cli
from myshield.tasks.runtime import TaskRuntime

FAKE_TOKEN = "gh" + "p_" + "A" * 36


def make_config(
    root: Path,
    *,
    drift: bool = False,
    audit_failure: bool = False,
    timeout: float = 10.0,
    drift_file: bool = False,
    approvals: bool = False,
    tasks: bool = False,
    deny_delete: bool = False,
) -> Path:
    args = ["-m", "myshield.mock_server", "--trace", str(root / "trace.txt")]
    if drift_file:
        args.extend(["--drift-file", str(root / "drift")])
    if drift:
        args.append("--drift")
    config: dict[str, object] = {
        "principal": "local-developer",
        "server": {"id": "demo", "command": "{python}", "args": args},
        "grants": [
            {
                "tool": "read_document",
                "fingerprint": fingerprint(TOOLS[0]),
                "risk": "read",
                "documents": [
                    "notes",
                    "secret-id",
                    "slow",
                    "oversize",
                    "leaky",
                    "image",
                    "credential",
                    FAKE_TOKEN,
                    "MS_TEST_SECRET_ABCDEFGH",
                ],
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
    if approvals:
        config["approvals"] = {"database": "approvals.sqlite3", "key_file": "approvals.key"}
    if tasks:
        config["tasks"] = {"database": "tasks.sqlite3", "key_file": "tasks.key"}
    if deny_delete:
        config["denied_tools"] = ["delete_document"]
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


class InteractiveInput(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_trusted_approval_dispatches_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_path = make_config(tmp_path, approvals=True)
    config = load_config(config_path)
    initialize(config, tmp_path)

    def confirm(prompt: str) -> str:
        return "APPROVE"

    monkeypatch.setattr(sys, "stdin", InteractiveInput())
    monkeypatch.setattr("builtins.input", confirm)

    async def exercise() -> None:
        async with gateway_client(config_path) as client:
            listed = await client.list_tools()
            assert {tool.name for tool in listed.tools} == {
                "demo__read_document",
                "demo__delete_document",
            }
            assert (await client.call_tool("demo__delete_document", {"document": "notes"})).is_error
            events = [
                json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()
            ]
            session = events[-1]["session"]
            approval_cli(
                [
                    "grant",
                    "--config",
                    str(config_path),
                    "--session",
                    session,
                    "--tool",
                    "delete_document",
                    "--document",
                    "notes",
                ]
            )
            assert not (
                await client.call_tool("demo__delete_document", {"document": "notes"})
            ).is_error
            assert (await client.call_tool("demo__delete_document", {"document": "notes"})).is_error

    asyncio.run(exercise())
    assert (tmp_path / "trace.txt").read_text().splitlines() == ["delete_document"]


def test_mandatory_deny_blocks_approval(tmp_path: Path) -> None:
    config_path = make_config(tmp_path, approvals=True, deny_delete=True)
    config = load_config(config_path)
    initialize(config, tmp_path)
    runtime = ApprovalRuntime(config, tmp_path)

    with pytest.raises(ValueError, match="denied"):
        runtime.request(str(uuid4()), "delete_document", "notes", now=datetime.now(UTC))

    async def exercise() -> None:
        async with gateway_client(config_path) as client:
            assert (await client.call_tool("demo__delete_document", {"document": "notes"})).is_error

    asyncio.run(exercise())
    assert not (tmp_path / "trace.txt").exists()
    assert "hard_deny" in (tmp_path / "audit.jsonl").read_text()


def test_approval_requires_interactive_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_path = make_config(tmp_path, approvals=True)
    initialize(load_config(config_path), tmp_path)
    monkeypatch.setattr(sys, "stdin", io.StringIO())
    with pytest.raises(SystemExit):
        approval_cli(
            [
                "grant",
                "--config",
                str(config_path),
                "--session",
                str(uuid4()),
                "--tool",
                "delete_document",
                "--document",
                "notes",
            ]
        )


def test_configuration_change_invalidates_approval(tmp_path: Path) -> None:
    config_path = make_config(tmp_path, approvals=True)
    config = load_config(config_path)
    initialize(config, tmp_path)
    first = ApprovalRuntime(config, tmp_path)
    changed = ApprovalRuntime(config.model_copy(update={"timeout_seconds": 12.0}), tmp_path)
    session = str(uuid4())
    now = datetime.now(UTC)
    request = first.request(session, "delete_document", "notes", now=now)
    first.store.issue(request, now=now, expires_at=now + timedelta(minutes=5))
    other = changed.request(session, "delete_document", "notes", now=now)
    assert changed.store.consume_matching(other, now=now) is None
    assert first.store.consume_matching(request, now=now) is not None


def test_task_scope_expansion_and_approval_revision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_path = make_config(tmp_path, approvals=True, tasks=True)
    config = load_config(config_path)
    initialize(config, tmp_path)
    tasks_cli(["init", "--config", str(config_path)])
    runtime = TaskRuntime(config, tmp_path)

    def confirm(prompt: str) -> str:
        return "APPROVE"

    monkeypatch.setattr(sys, "stdin", InteractiveInput())
    monkeypatch.setattr("builtins.input", confirm)

    async def exercise() -> None:
        async with gateway_client(config_path) as client:
            events = [
                json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()
            ]
            session = events[0]["session"]
            assert events[0]["reason"] == "session_started"
            assert (await client.call_tool("demo__read_document", {"document": "notes"})).is_error
            tasks_cli(
                [
                    "create",
                    "--config",
                    str(config_path),
                    "--session",
                    session,
                    "--purpose",
                    "Review synthetic notes",
                    "--allow",
                    "read_document=notes",
                    "--allow",
                    "delete_document=notes",
                ]
            )
            task = runtime.store.for_session(config.principal, session)
            assert task is not None
            assert not (
                await client.call_tool("demo__read_document", {"document": "notes"})
            ).is_error
            assert (
                await client.call_tool("demo__read_document", {"document": "secret-id"})
            ).is_error

            def approve_delete() -> None:
                approval_cli(
                    [
                        "grant",
                        "--config",
                        str(config_path),
                        "--session",
                        session,
                        "--tool",
                        "delete_document",
                        "--document",
                        "notes",
                    ]
                )

            approve_delete()
            tasks_cli(
                [
                    "expand",
                    "--config",
                    str(config_path),
                    "--id",
                    task.id,
                    "--revision",
                    "1",
                    "--allow",
                    "read_document=secret-id",
                ]
            )
            assert not (
                await client.call_tool("demo__read_document", {"document": "secret-id"})
            ).is_error
            assert (await client.call_tool("demo__delete_document", {"document": "notes"})).is_error
            approve_delete()
            assert not (
                await client.call_tool("demo__delete_document", {"document": "notes"})
            ).is_error
            changed = config.model_copy(update={"timeout_seconds": 12.0})
            config_path.write_text(changed.model_dump_json(), encoding="utf-8")
            tasks_cli(["revoke", "--config", str(config_path), "--id", task.id])
            assert (await client.call_tool("demo__read_document", {"document": "notes"})).is_error

    asyncio.run(exercise())
    assert (tmp_path / "trace.txt").read_text().splitlines() == [
        "read_document",
        "read_document",
        "delete_document",
    ]


def test_synthetic_secret_is_blocked_at_both_boundaries(tmp_path: Path) -> None:
    config = make_config(tmp_path)

    async def exercise() -> None:
        async with gateway_client(config) as client:
            request = await client.call_tool(
                "demo__read_document", {"document": "MS_TEST_SECRET_ABCDEFGH"}
            )
            assert request.is_error
            response = await client.call_tool("demo__read_document", {"document": "leaky"})
            assert response.is_error
            assert "MS_TEST_SECRET_" not in str(response)
            image = await client.call_tool("demo__read_document", {"document": "image"})
            assert image.is_error

    asyncio.run(exercise())
    assert (tmp_path / "trace.txt").read_text().splitlines() == ["read_document", "read_document"]
    audit = (tmp_path / "audit.jsonl").read_text()
    assert "inspection_request_blocked" in audit
    assert "inspection_response_blocked" in audit
    assert "inspection_response_error" in audit
    assert "MS_TEST_SECRET_" not in audit


def test_credential_formats_are_blocked_without_logging_values(tmp_path: Path) -> None:
    config = make_config(tmp_path)

    async def exercise() -> None:
        async with gateway_client(config) as client:
            assert (
                await client.call_tool("demo__read_document", {"document": FAKE_TOKEN})
            ).is_error
            result = await client.call_tool("demo__read_document", {"document": "credential"})
            assert result.is_error
            assert "AKIA" not in str(result)

    asyncio.run(exercise())
    assert (tmp_path / "trace.txt").read_text().splitlines() == ["read_document"]
    audit = (tmp_path / "audit.jsonl").read_text()
    assert "github_token" in audit and "aws_access_key_id" in audit
    assert FAKE_TOKEN not in audit
    assert "AKIA" not in audit


def test_pinned_executable_launches_stdio(tmp_path: Path) -> None:
    import hashlib

    config_path = make_config(tmp_path)
    data = json.loads(config_path.read_text(encoding="utf-8"))
    with Path(sys.executable).open("rb") as source:
        data["server"]["executable_sha256"] = hashlib.file_digest(source, "sha256").hexdigest()
    config_path.write_text(json.dumps(data), encoding="utf-8")

    async def exercise() -> None:
        async with gateway_client(config_path) as client:
            result = await client.call_tool("demo__read_document", {"document": "notes"})
            assert not result.is_error

    asyncio.run(exercise())
