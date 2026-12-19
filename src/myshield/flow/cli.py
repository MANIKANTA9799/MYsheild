"""Create a local data-flow report from an audit file."""

import argparse
import sys
from pathlib import Path

from myshield.flow.report import read_events, render_flow


def main(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(description="Visualize local audit metadata")
    parser.add_argument("--audit", required=True, type=Path)
    parser.add_argument("--html", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        report = render_flow(read_events(args.audit))
        with args.html.open("x", encoding="utf-8") as output:
            output.write(report)
    except (OSError, ValueError, UnicodeError):
        print("Flow report unavailable. Check the audit file and new output path.", file=sys.stderr)
        raise SystemExit(1) from None
    print("Flow report created.")
