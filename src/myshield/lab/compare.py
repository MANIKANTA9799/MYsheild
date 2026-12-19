"""Compare the policy ceilings against fixed synthetic tool fixtures."""

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from myshield.audit import AuditSink
from myshield.config import GatewayConfig
from myshield.gateway import Gateway
from myshield.mock_server import TOOLS
from myshield.policy.contracts import CallContext, ToolId
from myshield.policy.evaluator import evaluate


@dataclass(frozen=True, slots=True)
class PolicyComparison:
    case: str
    baseline: str
    candidate: str
    changed: bool


def compare_policies(
    baseline: GatewayConfig, candidate: GatewayConfig, *, now: datetime
) -> list[PolicyComparison]:
    if baseline.server.id != "demo" or candidate.server.id != "demo":
        raise ValueError("Policy comparison requires the synthetic demo server ID")
    results: list[PolicyComparison] = []
    gateways = [Gateway(config, AuditSink(Path("unused"))) for config in (baseline, candidate)]
    snapshots = [gateway.snapshot(TOOLS) for gateway in gateways]
    for tool in TOOLS:
        for document in ("notes", "other"):
            decisions: list[str] = []
            for gateway, snapshot in zip(gateways, snapshots, strict=True):
                call = CallContext(
                    gateway.config.principal, gateway.session, ToolId("demo", tool.name), document
                )
                decision = evaluate(call, snapshot, now=now)
                decisions.append(f"{decision.kind.value}.{decision.reason.value}")
            results.append(
                PolicyComparison(
                    f"{tool.name}.{document}",
                    decisions[0],
                    decisions[1],
                    decisions[0] != decisions[1],
                )
            )
    return results
