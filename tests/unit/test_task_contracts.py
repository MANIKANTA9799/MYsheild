import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Barrier

import pytest

from myshield.policy.contracts import Risk, ToolDefinition, ToolId
from myshield.tasks.contracts import BoundScope, ScopeBinder, permits
from myshield.tasks.store import ContractConflict, ContractInactive, ContractStore

NOW = datetime(2026, 1, 1, tzinfo=UTC)
BINDER = ScopeBinder(b"k" * 32)
DEFINITION = ToolDefinition(ToolId("demo", "read_document"), "a" * 64, Risk.READ)
FIRST = BINDER.bind(DEFINITION, "private-notes")
SECOND = BINDER.bind(DEFINITION, "other-notes")
THIRD = BINDER.bind(DEFINITION, "third-notes")
CEILING = frozenset({FIRST, SECOND, THIRD})


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


def create(store: ContractStore) -> str:
    return store.create(
        principal="developer",
        session="session-1",
        policy_revision="policy-1",
        purpose="Review synthetic documents",
        scopes=frozenset({FIRST}),
        ceiling=CEILING,
        expires_at=NOW + timedelta(hours=1),
    ).id


def expand(
    store: ContractStore, identifier: str, additions: frozenset[BoundScope], revision: int = 1
) -> int:
    return store.expand(
        identifier,
        principal="developer",
        session="session-1",
        policy_revision="policy-1",
        expected_revision=revision,
        additions=additions,
        ceiling=CEILING,
    ).revision


def test_expansion_preserves_identity_and_history(tmp_path: Path) -> None:
    path = tmp_path / "tasks.sqlite3"
    clock = Clock()
    store = ContractStore(path, clock=clock)
    identifier = create(store)
    clock.now += timedelta(minutes=1)
    assert expand(store, identifier, frozenset({SECOND})) == 2
    reopened = ContractStore(path, clock=clock)
    current = reopened.get(identifier)
    assert current.id == identifier
    assert current.scopes == frozenset({FIRST, SECOND})
    assert current.expires_at == NOW + timedelta(hours=1)
    assert [revision for revision, _, _ in reopened.history(identifier)] == [1, 2]
    assert b"private-notes" not in path.read_bytes()
    assert b"other-notes" not in path.read_bytes()


def test_scope_intersects_current_ceiling_and_identity(tmp_path: Path) -> None:
    store = ContractStore(tmp_path / "tasks.sqlite3", clock=Clock())
    contract = store.get(create(store))
    values = {
        "principal": "developer",
        "session": "session-1",
        "policy_revision": "policy-1",
    }
    assert permits(contract, **values, scope=FIRST, ceiling=CEILING, now=NOW)
    assert not permits(contract, **values, scope=SECOND, ceiling=CEILING, now=NOW)
    assert not permits(contract, **values, scope=FIRST, ceiling=frozenset(), now=NOW)
    assert not permits(
        contract, **values, scope=FIRST, ceiling=CEILING, now=NOW + timedelta(hours=1)
    )
    assert not permits(
        contract,
        principal="other",
        session="session-1",
        policy_revision="policy-1",
        scope=FIRST,
        ceiling=CEILING,
        now=NOW,
    )
    assert not permits(
        contract,
        principal="developer",
        session="other",
        policy_revision="policy-1",
        scope=FIRST,
        ceiling=CEILING,
        now=NOW,
    )
    assert not permits(
        contract,
        principal="developer",
        session="session-1",
        policy_revision="policy-2",
        scope=FIRST,
        ceiling=CEILING,
        now=NOW,
    )


def test_stale_revision_and_ceiling_reject_expansion(tmp_path: Path) -> None:
    store = ContractStore(tmp_path / "tasks.sqlite3", clock=Clock())
    identifier = create(store)
    assert expand(store, identifier, frozenset({SECOND})) == 2
    with pytest.raises(ContractConflict):
        expand(store, identifier, frozenset({THIRD}))
    with pytest.raises(ValueError, match="ceiling"):
        store.expand(
            identifier,
            principal="developer",
            session="session-1",
            policy_revision="policy-1",
            expected_revision=2,
            additions=frozenset({THIRD}),
            ceiling=frozenset({FIRST, SECOND}),
        )
    with pytest.raises(ContractConflict, match="Policy"):
        store.expand(
            identifier,
            principal="developer",
            session="session-1",
            policy_revision="policy-2",
            expected_revision=2,
            additions=frozenset({THIRD}),
            ceiling=CEILING,
        )
    assert len(store.history(identifier)) == 2


def test_revocation_and_expiry_block_expansion(tmp_path: Path) -> None:
    clock = Clock()
    store = ContractStore(tmp_path / "tasks.sqlite3", clock=clock)
    identifier = create(store)
    assert store.revoke(identifier)
    assert not store.revoke(identifier)
    assert store.get(identifier).revoked_at == NOW
    with pytest.raises(ContractInactive):
        expand(store, identifier, frozenset({SECOND}))
    other_store = ContractStore(tmp_path / "other.sqlite3", clock=clock)
    other = create(other_store)
    clock.now += timedelta(hours=1)
    with pytest.raises(ContractInactive):
        expand(other_store, other, frozenset({SECOND}))


def test_concurrent_expansions_have_one_winner(tmp_path: Path) -> None:
    store = ContractStore(tmp_path / "tasks.sqlite3", clock=Clock())
    identifier = create(store)
    barrier = Barrier(2)

    def run(scope: BoundScope) -> bool:
        barrier.wait(timeout=10)
        try:
            expand(store, identifier, frozenset({scope}))
            return True
        except ContractConflict:
            return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(run, scope) for scope in (SECOND, THIRD)]
        results = [future.result() for future in futures]
    assert results.count(True) == 1
    assert store.get(identifier).revision == 2
    assert len(store.history(identifier)) == 2


def test_scope_binds_resource_definition_and_key() -> None:
    changed = ToolDefinition(DEFINITION.tool, "b" * 64, Risk.READ)
    assert BINDER.bind(DEFINITION, "other-notes") != FIRST
    assert BINDER.bind(changed, "private-notes") != FIRST
    assert ScopeBinder(b"x" * 32).bind(DEFINITION, "private-notes") != FIRST
    with pytest.raises(ValueError):
        ScopeBinder(b"short")
    with pytest.raises(ValueError):
        BINDER.bind(ToolDefinition(DEFINITION.tool, "a" * 64, Risk.UNKNOWN), "notes")


def test_invalid_lifetimes_and_database_versions(tmp_path: Path) -> None:
    path = tmp_path / "tasks.sqlite3"
    store = ContractStore(path, clock=Clock())
    with pytest.raises(ValueError, match="lifetime"):
        store.create(
            principal="developer",
            session="session-1",
            policy_revision="policy-1",
            purpose="Review synthetic documents",
            scopes=frozenset(),
            ceiling=CEILING,
            expires_at=NOW + timedelta(days=2),
        )
    with sqlite3.connect(path) as connection:
        connection.execute("PRAGMA user_version = 99")
    with pytest.raises(ValueError, match="Unsupported"):
        ContractStore(path, clock=Clock())


def test_authorize_reads_current_revocation_and_revision(tmp_path: Path) -> None:
    store = ContractStore(tmp_path / "tasks.sqlite3", clock=Clock())
    identifier = create(store)

    def allowed(scope: BoundScope) -> bool:
        return store.authorize(
            identifier,
            principal="developer",
            session="session-1",
            policy_revision="policy-1",
            scope=scope,
            ceiling=CEILING,
        )

    assert allowed(FIRST)
    assert not allowed(SECOND)
    expand(store, identifier, frozenset({SECOND}))
    assert allowed(SECOND)
    store.revoke(identifier)
    assert not allowed(FIRST)
    assert not allowed(SECOND)


def test_session_cannot_register_a_second_task(tmp_path: Path) -> None:
    store = ContractStore(tmp_path / "tasks.sqlite3", clock=Clock())
    identifier = create(store)
    with pytest.raises(ContractConflict, match="already exists"):
        create(store)
    assert store.for_session("developer", "session-1") == store.get(identifier)
