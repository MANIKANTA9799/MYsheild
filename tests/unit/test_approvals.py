import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Barrier

import pytest

from myshield.approvals.binding import ApprovalRequest, RequestBinder
from myshield.approvals.store import ApprovalStore, Consumption
from myshield.policy.contracts import Risk, ToolId

NOW = datetime(2026, 1, 1, tzinfo=UTC)
KEY = b"k" * 32
REQUEST = ApprovalRequest(
    principal="developer",
    session="session-1",
    tool=ToolId("demo", "delete_document"),
    resource="notes",
    tool_fingerprint="a" * 64,
    risk=Risk.DESTRUCTIVE,
    policy_revision="policy-1",
    contract_revision="task-1",
    arguments={"document": "notes"},
)


def store_at(path: Path, key: bytes = KEY) -> ApprovalStore:
    return ApprovalStore(path, RequestBinder(key))


def issue(store: ApprovalStore) -> str:
    return store.issue(REQUEST, now=NOW, expires_at=NOW + timedelta(minutes=5))


def test_consumption_is_single_use_across_restart(tmp_path: Path) -> None:
    path = tmp_path / "approvals.sqlite3"
    identifier = issue(store_at(path))
    assert store_at(path).consume(identifier, REQUEST, now=NOW) is Consumption.CONSUMED
    assert store_at(path).consume(identifier, REQUEST, now=NOW) is Consumption.ALREADY_USED
    with sqlite3.connect(path) as connection:
        row = connection.execute("SELECT * FROM approvals").fetchone()
    assert "notes" not in str(row)
    assert "developer" not in str(row)


@pytest.mark.parametrize(
    "changed",
    [
        replace(REQUEST, principal="other"),
        replace(REQUEST, session="other"),
        replace(REQUEST, tool=ToolId("other", REQUEST.tool.name)),
        replace(REQUEST, resource="other"),
        replace(REQUEST, tool_fingerprint="b" * 64),
        replace(REQUEST, risk=Risk.WRITE),
        replace(REQUEST, policy_revision="policy-2"),
        replace(REQUEST, contract_revision="task-2"),
        replace(REQUEST, arguments={"document": "other"}),
    ],
)
def test_changed_request_cannot_consume(tmp_path: Path, changed: ApprovalRequest) -> None:
    store = store_at(tmp_path / "approvals.sqlite3")
    identifier = issue(store)
    assert store.consume(identifier, changed, now=NOW) is Consumption.MISMATCH
    assert store.consume(identifier, REQUEST, now=NOW) is Consumption.CONSUMED


def test_expiry_revocation_and_wrong_key(tmp_path: Path) -> None:
    path = tmp_path / "approvals.sqlite3"
    store = store_at(path)
    identifier = issue(store)
    assert store_at(path, b"x" * 32).consume(identifier, REQUEST, now=NOW) is Consumption.MISMATCH
    assert store.consume(identifier, REQUEST, now=NOW + timedelta(minutes=5)) is Consumption.EXPIRED
    assert store.consume(identifier, REQUEST, now=NOW - timedelta(seconds=1)) is Consumption.EXPIRED
    assert store.revoke(identifier, now=NOW)
    assert not store.revoke(identifier, now=NOW)
    assert store.consume(identifier, REQUEST, now=NOW) is Consumption.REVOKED
    assert store.consume("missing", REQUEST, now=NOW) is Consumption.NOT_FOUND


def test_concurrent_consumption_has_one_winner(tmp_path: Path) -> None:
    path = tmp_path / "approvals.sqlite3"
    store = store_at(path)
    identifier = issue(store)
    barrier = Barrier(8)

    def consume() -> Consumption:
        barrier.wait(timeout=10)
        return store.consume(identifier, REQUEST, now=NOW)

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(consume) for _ in range(8)]
        results = [future.result() for future in futures]
    assert results.count(Consumption.CONSUMED) == 1
    assert results.count(Consumption.ALREADY_USED) == 7


def test_canonical_binding_and_invalid_inputs(tmp_path: Path) -> None:
    binder = RequestBinder(KEY)
    first = replace(REQUEST, arguments={"b": [1, True], "a": "x"})
    second = replace(REQUEST, arguments={"a": "x", "b": [1, True]})
    assert binder.digest(first) == binder.digest(second)
    for value in (float("nan"), 1.5, 2**60, object()):
        with pytest.raises(ValueError):
            binder.digest(replace(REQUEST, arguments={"value": value}))
    with pytest.raises(ValueError):
        RequestBinder(b"short")
    with pytest.raises(ValueError):
        replace(REQUEST, risk=Risk.READ)
    store = store_at(tmp_path / "approvals.sqlite3")
    with pytest.raises(ValueError):
        store.issue(REQUEST, now=NOW, expires_at=NOW + timedelta(minutes=16))


def test_future_schema_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "future.sqlite3"
    with sqlite3.connect(path) as connection:
        connection.execute("PRAGMA user_version = 99")
    with pytest.raises(ValueError, match="Unsupported"):
        store_at(path)


def test_matching_consumption_is_atomic_and_scoped(tmp_path: Path) -> None:
    store = store_at(tmp_path / "approvals.sqlite3")
    identifier = issue(store)
    assert store.consume_matching(replace(REQUEST, session="other"), now=NOW) is None
    barrier = Barrier(8)

    def consume() -> str | None:
        barrier.wait(timeout=10)
        return store.consume_matching(REQUEST, now=NOW)

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(consume) for _ in range(8)]
        results = [future.result() for future in futures]
    assert results.count(identifier) == 1
    assert results.count(None) == 7


def test_matching_consumption_respects_revocation_and_expiry(tmp_path: Path) -> None:
    store = store_at(tmp_path / "approvals.sqlite3")
    identifier = issue(store)
    assert store.consume_matching(REQUEST, now=NOW + timedelta(minutes=5)) is None
    assert store.revoke(identifier, now=NOW)
    assert store.consume_matching(REQUEST, now=NOW) is None
