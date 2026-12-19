"""CLI for the local synthetic regression lab."""

import argparse
import asyncio
import json
from dataclasses import asdict

from myshield.lab.runner import run_lab


def main(argv: list[str]) -> None:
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
