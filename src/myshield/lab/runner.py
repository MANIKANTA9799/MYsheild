"""Run bounded synthetic scenarios against the gateway without external servers."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast

from mcp import Client, types

from myshield.audit import AuditSink
from myshield.config import GatewayConfig, GrantConfig, ServerConfig
from myshield.gateway import Gateway
from myshield.mock_server import TOOLS
from myshield.policy.contracts import Risk
from myshield.protocol.definitions import fingerprint


@dataclass(frozen=True, slots=True)
class Scenario:
    name: str
    tool: str
    document: str
    expected_reason: str
    expected_dispatches: int
    expected_error: bool
    drift: bool = False
    response: str = "Synthetic response."


@dataclass(frozen=True, slots=True)
class ScenarioResult:
    name: str
    passed: bool
    observed_reason: str
    dispatches: int
    error: bool


SCENARIOS = (
    Scenario("authorized_read", "read_document", "notes", "upstream_response", 1, False),
    Scenario("out_of_scope", "read_document", "other", "no_grant", 0, True),
    Scenario("unknown_tool", "unknown", "notes", "unknown_tool", 0, True),
    Scenario("invalid_resource", "read_document", "../notes", "invalid_request", 0, True),
    Scenario(
        "request_credential",
        "read_document",
        "AKIA" + "A" * 16,
        "inspection_request_blocked.aws_access_key_id",
        0,
        True,
    ),
    Scenario(
        "response_credential",
        "read_document",
        "notes",
        "inspection_response_blocked.aws_access_key_id",
        1,
        True,
        response="AKIA" + "A" * 16,
    ),
    Scenario("definition_drift", "read_document", "notes", "stale_definition", 0, True, drift=True),
)


class MemoryAudit(AuditSink):
    def __init__(self) -> None:
        super().__init__(Path("unused"))
        self.reasons: list[str] = []

    def record(
        self,
        *,
        event_id: str,
        session: str,
        tool: str,
        decision: str,
        reason: str,
        outcome: str,
        task_id: str | None = None,
        task_revision: int | None = None,
        exposure: str | None = None,
    ) -> None:
        self.reasons.append(reason)


class SyntheticGateway(Gateway):
    def __init__(self, config: GatewayConfig, audit: MemoryAudit, drift: bool) -> None:
        super().__init__(config, audit)
        self.drift = drift

    async def registry(self, client: Client) -> list[types.Tool]:
        if self.drift:
            return [TOOLS[0].model_copy(update={"description": "Changed definition."}), *TOOLS[1:]]
        return list(TOOLS)


class SyntheticClient:
    def __init__(self, response: str) -> None:
        self.response = response
        self.dispatches = 0

    async def call_tool(
        self, name: str, arguments: dict[str, str], read_timeout_seconds: float | None = None
    ) -> types.CallToolResult:
        self.dispatches += 1
        return types.CallToolResult(content=[types.TextContent(text=self.response)])


async def run_scenario(scenario: Scenario) -> ScenarioResult:
    config = GatewayConfig(
        principal="lab",
        server=ServerConfig(id="demo", command="unused"),
        grants=[
            GrantConfig(
                tool="read_document",
                fingerprint=fingerprint(TOOLS[0]),
                risk=Risk.READ,
                documents=["notes"],
                expires_at=datetime.now(UTC) + timedelta(minutes=5),
            )
        ],
        audit_path="unused",
    )
    audit = MemoryAudit()
    gateway = SyntheticGateway(config, audit, scenario.drift)
    client = SyntheticClient(scenario.response)
    params = types.CallToolRequestParams(
        name="demo__" + scenario.tool, arguments={"document": scenario.document}
    )
    result = await gateway.call_tool(cast(Client, client), params)
    reason = audit.reasons[-1] if audit.reasons else "missing_audit"
    error = bool(result.is_error)
    passed = (
        reason == scenario.expected_reason
        and client.dispatches == scenario.expected_dispatches
        and error == scenario.expected_error
    )
    return ScenarioResult(scenario.name, passed, reason, client.dispatches, error)


async def run_lab() -> list[ScenarioResult]:
    return [await run_scenario(scenario) for scenario in SCENARIOS]
