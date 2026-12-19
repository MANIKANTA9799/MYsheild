"""CLI for the local synthetic regression lab."""

import argparse
import asyncio
import json
import sys
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from myshield.config import load_config
from myshield.lab.compare import compare_policies
from myshield.lab.inspection import evaluate_inspection
from myshield.lab.runner import run_lab


def main(argv: list[str]) -> None:
    if argv[:1] == ["inspect"]:
        inspect(argv[1:])
        return
    if argv[:1] == ["compare"]:
        compare(argv[1:])
        return
    parser = argparse.ArgumentParser(description="Run offline synthetic gateway checks")
    parser.parse_args(argv)
    results = asyncio.run(run_lab())
    print(
        json.dumps(
            {
                "passed": all(item.passed for item in results),
                "scenarios": [asdict(item) for item in results],
            },
            indent=2,
        )
    )
    if not all(item.passed for item in results):
        raise SystemExit(1)


def compare(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(description="Compare policy ceilings with synthetic fixtures")
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        results = compare_policies(
            load_config(args.baseline), load_config(args.candidate), now=datetime.now(UTC)
        )
    except (OSError, ValueError):
        print("Policy comparison unavailable. Check the synthetic configurations.", file=sys.stderr)
        raise SystemExit(1) from None
    print(json.dumps({"cases": [asdict(item) for item in results]}, indent=2))


def inspect(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(description="Evaluate local inspection on synthetic samples")
    parser.add_argument("--repeats", type=int, default=100)
    args = parser.parse_args(argv)
    if not 1 <= args.repeats <= 1000:
        parser.error("repeats must be between 1 and 1000")
    print(json.dumps(evaluate_inspection(args.repeats), indent=2))
