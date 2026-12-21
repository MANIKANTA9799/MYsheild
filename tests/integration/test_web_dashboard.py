import json
from collections.abc import Iterator
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread

import pytest

from myshield.config import load_config
from myshield.web.server import DashboardContext, DashboardServer
from myshield.web.views import snapshot


@pytest.fixture
def dashboard(tmp_path: Path) -> Iterator[DashboardServer]:
    source = Path(__file__).resolve().parents[2] / "examples/gateway.json"
    config = load_config(source)
    config.audit_path = str(tmp_path / "audit.jsonl")
    config_path = tmp_path / "gateway.json"
    server = DashboardServer(0, DashboardContext(config, config_path))
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def request(
    server: DashboardServer, method: str, path: str, headers: dict[str, str]
) -> tuple[int, bytes]:
    with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as connection:
        connection.request(method, path, headers=headers)
        response = connection.getresponse()
        return response.status, response.read()


def test_dashboard_requires_token_and_valid_host(dashboard: DashboardServer) -> None:
    status, body = request(dashboard, "GET", "/", {})
    assert status == 200 and b"MyShield Control Center" in body
    assert request(dashboard, "GET", "/api/snapshot", {})[0] == 401
    assert request(dashboard, "GET", "/", {"Host": "attacker.invalid"})[0] == 403
    auth = {"Authorization": f"Bearer {dashboard.token}"}
    assert request(dashboard, "GET", "/api/snapshot", {**auth, "Origin": "null"})[0] == 403
    status, body = request(dashboard, "GET", "/api/snapshot", auth)
    assert status == 200
    data = json.loads(body)
    assert data["gateway"]["state"] == "configured"
    assert "documents" not in data["permissions"][0]
    assert dashboard.token.encode() not in body
    assert request(dashboard, "GET", "/assets/../gateway.json", auth)[0] == 404


def test_dashboard_lab_requires_same_origin(dashboard: DashboardServer) -> None:
    auth = {"Authorization": f"Bearer {dashboard.token}"}
    assert request(dashboard, "POST", "/api/lab", auth)[0] == 403
    assert (
        request(dashboard, "POST", "/api/lab", {**auth, "Origin": "https://example.org"})[0] == 403
    )
    status, body = request(dashboard, "POST", "/api/lab", {**auth, "Origin": dashboard.origin})
    assert status == 200
    assert json.loads(body)["passed"] is True
    assert (
        request(
            dashboard,
            "POST",
            "/api/lab",
            {**auth, "Origin": dashboard.origin, "Content-Length": "1"},
        )[0]
        == 400
    )


def test_snapshot_does_not_create_missing_databases(tmp_path: Path) -> None:
    source = Path(__file__).resolve().parents[2] / "examples/gateway-tasks.json"
    config = load_config(source)
    data = snapshot(config, tmp_path, None, None, tmp_path / "gateway.json")
    assert data["tasks"] == {"configured": True, "available": False, "items": []}
    assert list(tmp_path.iterdir()) == []


def test_snapshot_reads_only_public_store_metadata(tmp_path: Path) -> None:
    from datetime import UTC, datetime, timedelta

    from myshield.approvals.binding import ApprovalRequest, RequestBinder
    from myshield.approvals.store import ApprovalStore
    from myshield.policy.contracts import Risk, ToolId
    from myshield.tasks.store import ContractStore

    config = load_config(Path(__file__).resolve().parents[2] / "examples/gateway-tasks.json")
    task_db = tmp_path / "tasks.sqlite3"
    approval_db = tmp_path / "approvals.sqlite3"
    now = datetime.now(UTC)
    task = ContractStore(task_db).create(
        principal="test",
        session="session",
        policy_revision="policy",
        purpose="Private purpose",
        scopes=frozenset(),
        ceiling=frozenset(),
        expires_at=now + timedelta(hours=1),
    )
    store = ApprovalStore(approval_db, RequestBinder(b"x" * 32))
    approval = store.issue(
        ApprovalRequest(
            principal="test",
            session="session",
            tool=ToolId("demo", "delete_document"),
            resource="private-document",
            tool_fingerprint="a" * 64,
            risk=Risk.DESTRUCTIVE,
            policy_revision="policy",
            contract_revision="contract",
            arguments={"document": "private-document"},
        ),
        now=now,
        expires_at=now + timedelta(minutes=5),
    )
    data = snapshot(config, tmp_path, None, None, tmp_path / "gateway.json")
    encoded = json.dumps(data)
    assert task.id in encoded and approval in encoded
    assert "Private purpose" not in encoded
    assert "private-document" not in encoded
    assert "a" * 64 not in encoded
