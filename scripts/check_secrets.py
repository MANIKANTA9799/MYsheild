"""Scan tracked text files for selected credential formats without printing values."""

import subprocess
from pathlib import Path

from myshield.inspection.local import credential_rule


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    names = subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode("utf-8").split("\0")
    findings = 0
    for name in names:
        if not name:
            continue
        path = root / name
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root):
            continue
        with path.open("rb") as source:
            content = source.read(2_097_153)
        if len(content) > 2_097_152:
            print(f"File exceeds scan limit: {name}")
            findings += 1
            continue
        if b"\0" in content:
            continue
        try:
            lines = content.decode("utf-8").splitlines()
        except UnicodeDecodeError:
            continue
        for number, line in enumerate(lines, 1):
            rule = credential_rule(line)
            if rule:
                print(f"{name}:{number}: {rule}")
                findings += 1
    if findings:
        return 1
    print("No selected credential formats found in tracked text files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
