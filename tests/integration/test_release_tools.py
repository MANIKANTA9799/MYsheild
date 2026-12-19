import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from myshield.client import gateway_client
from myshield.config import load_config
from myshield.lab.compare import compare_policies
from myshield.lab.inspection import evaluate_inspection


def test_policy_comparison_detects_changed_ceiling() -> None:
    path = Path(__file__).resolve().parents[2] / "examples/gateway.json"
    baseline, candidate = load_config(path), load_config(path)
    baseline.grants[0].expires_at = datetime.now(UTC) + timedelta(hours=1)
    candidate.grants = []
    results = compare_policies(baseline, candidate, now=datetime.now(UTC))
    assert any(item.changed for item in results)
    assert any(item.case == "read_document.notes" and item.changed for item in results)


def test_inspection_evaluation_uses_labeled_synthetic_samples() -> None:
    result = evaluate_inspection(2)
    assert result["true_positive"] == 4
    assert result["true_negative"] == 3
    assert result["false_positive"] == result["false_negative"] == result["errors"] == 0
    assert result["p95_microseconds"] >= result["p50_microseconds"]


def test_custom_agent_client_uses_gateway(tmp_path: Path) -> None:
    path = Path(__file__).resolve().parents[2] / "examples/gateway.json"

    config = load_config(path)
    config.grants[0].expires_at = datetime.now(UTC) + timedelta(hours=1)
    config.audit_path = str(tmp_path / "audit.jsonl")
    path = tmp_path / "gateway.json"
    path.write_text(config.model_dump_json(), encoding="utf-8")

    async def exercise() -> None:
        async with gateway_client(path) as client:
            tools = await client.list_tools()
            assert any(tool.name == "demo__read_document" for tool in tools.tools)
            result = await client.call_tool("demo__read_document", {"document": "other"})
            assert result.is_error

    asyncio.run(exercise())


def test_proposal_cli_reviews_synthetic_server(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import json

    from myshield.cli import run

    config = load_config(Path(__file__).resolve().parents[2] / "examples/gateway.json")
    asyncio.run(run("propose", config, tmp_path, document="notes"))
    output = json.loads(capsys.readouterr().out)
    assert output["status"] == "review_required"
    assert output["grants"][0]["tool"] == "read_document"
    assert not (tmp_path / "audit.jsonl").exists()
