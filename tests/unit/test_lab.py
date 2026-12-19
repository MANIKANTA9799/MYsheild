import asyncio
from dataclasses import replace

from myshield.lab.runner import SCENARIOS, run_lab, run_scenario


def test_lab_checks_all_synthetic_scenarios() -> None:
    results = asyncio.run(run_lab())
    assert len(results) == len(SCENARIOS)
    assert all(result.passed for result in results)


def test_lab_detects_unexpected_behavior() -> None:
    wrong = replace(SCENARIOS[0], expected_dispatches=0)
    result = asyncio.run(run_scenario(wrong))
    assert not result.passed
    assert result.dispatches == 1
