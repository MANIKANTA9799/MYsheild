import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast

import pytest
from mcp import Client, types

from myshield.audit import AuditSink
from myshield.config import load_config
from myshield.gateway import Gateway
from myshield.inspection.local import (
    InspectionResult,
    InspectionStatus,
    LocalInspector,
    inspect_response,
    inspection_reason,
)
from myshield.mock_server import TOOLS


def test_inspector_scans_nested_values_and_keys() -> None:
    inspector = LocalInspector()
    assert inspector.inspect({"safe": [1, True, None]}).status is InspectionStatus.CLEAN
    assert (
        inspector.inspect({"nested": [{"MS_TEST_SECRET_ABCDEFGH": "value"}]}).status
        is InspectionStatus.BLOCKED
    )
    assert (
        inspector.inspect(["prefix MS_TEST_SECRET_ABCDEFGH suffix"]).status
        is InspectionStatus.BLOCKED
    )
    assert inspector.inspect(float("nan")).status is InspectionStatus.ERROR
    assert inspector.inspect(object()).status is InspectionStatus.ERROR
    assert inspector.inspect("x" * 1_048_577).status is InspectionStatus.ERROR
    nested: list[object] = []
    nested.append(nested)
    assert inspector.inspect(nested).status is InspectionStatus.ERROR


def test_response_inspection_covers_metadata_and_split_text() -> None:
    inspector = LocalInspector()
    split = types.CallToolResult(
        content=[
            types.TextContent(text="MS_TEST_"),
            types.TextContent(text="SECRET_ABCDEFGH"),
        ]
    )
    assert inspect_response(inspector, split).status is InspectionStatus.BLOCKED
    structured = types.CallToolResult(
        content=[types.TextContent(text="safe")],
        structured_content={"nested": "MS_TEST_SECRET_ABCDEFGH"},
    )
    assert inspect_response(inspector, structured).status is InspectionStatus.BLOCKED
    image = types.ImageContent(data="AA==", mime_type="image/png")
    assert (
        inspect_response(inspector, types.CallToolResult(content=[image])).status
        is InspectionStatus.ERROR
    )


class FailingInspector:
    def __init__(self, fail_at: int) -> None:
        self.calls = 0
        self.fail_at = fail_at

    def inspect(self, value: object) -> InspectionResult:
        self.calls += 1
        if self.calls == self.fail_at:
            raise RuntimeError("synthetic detector failure")
        return LocalInspector().inspect(value)


class FakeClient:
    def __init__(self) -> None:
        self.calls = 0

    async def call_tool(
        self, name: str, arguments: dict[str, str], read_timeout_seconds: float | None = None
    ) -> types.CallToolResult:
        self.calls += 1
        return types.CallToolResult(content=[types.TextContent(text="Synthetic response.")])


class FakeRegistryGateway(Gateway):
    async def registry(self, client: Client) -> list[types.Tool]:
        return TOOLS


@pytest.mark.parametrize("fail_at,expected_dispatches", [(1, 0), (2, 1)])
def test_inspection_failure_blocks_the_boundary(
    tmp_path: Path, fail_at: int, expected_dispatches: int
) -> None:
    config = load_config(Path(__file__).resolve().parents[2] / "examples" / "gateway.json")
    config.grants[0].expires_at = datetime.now(UTC) + timedelta(hours=1)
    audit = tmp_path / "audit.jsonl"
    gateway = FakeRegistryGateway(config, AuditSink(audit), inspector=FailingInspector(fail_at))
    client = FakeClient()

    async def exercise() -> None:
        params = types.CallToolRequestParams(
            name="demo__read_document", arguments={"document": "notes"}
        )
        result = await gateway.call_tool(cast(Client, client), params)
        assert result.is_error

    asyncio.run(exercise())
    assert client.calls == expected_dispatches
    assert "inspection_" in audit.read_text()


@pytest.mark.parametrize(
    ("value", "rule"),
    [
        ("gh" + "p_" + "A" * 36, "github_token"),
        ("github_" + "pat_" + "A" * 40, "github_token"),
        ("AKIA" + "A" * 16, "aws_access_key_id"),
        ("ASIA" + "B" * 16, "aws_access_key_id"),
        ("-----BEGIN " + "RSA PRIVATE KEY-----", "private_key_header"),
        ("-----BEGIN " + "OPENSSH PRIVATE KEY-----", "private_key_header"),
        ("-----BEGIN " + "PRIVATE KEY-----", "private_key_header"),
    ],
)
def test_credential_formats_use_synthetic_values(value: str, rule: str) -> None:
    result = LocalInspector().inspect({"nested": ["prefix " + value + " suffix"]})
    assert result.status is InspectionStatus.BLOCKED
    assert result.rule == rule
    assert value not in result.rule


@pytest.mark.parametrize(
    "value",
    [
        "gh" + "p_short",
        "github_" + "pat_short",
        "AKIA" + "A" * 15,
        "AKIA" + "A" * 17,
        "ordinary uppercase IDENTIFIER123456",
        "0123456789abcdef" * 3,
        "-----BEGIN PUBLIC KEY-----",
    ],
)
def test_ordinary_values_are_not_classified_as_credentials(value: str) -> None:
    assert LocalInspector().inspect(value).status is InspectionStatus.CLEAN


def test_audit_reason_excludes_unknown_detector_output() -> None:
    result = InspectionResult(InspectionStatus.BLOCKED, "private-value")
    assert inspection_reason("request", result) == "inspection_request_blocked"
    assert inspection_reason("response", None) == "inspection_response_error"
