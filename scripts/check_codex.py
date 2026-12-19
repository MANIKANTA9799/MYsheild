"""Check Codex discovery and a synthetic call using an isolated profile."""

import json
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from myshield.mock_server import TOOLS
from myshield.protocol.definitions import fingerprint


def main() -> None:
    executable = shutil.which("codex")
    if executable is None:
        raise SystemExit("Codex CLI is not on PATH.")
    with tempfile.TemporaryDirectory(prefix="myshield-codex-") as directory:
        home = Path(directory)
        gateway = home / "gateway.json"
        gateway.write_text(
            json.dumps(
                {
                    "principal": "codex-probe",
                    "server": {
                        "id": "demo",
                        "command": "{python}",
                        "args": ["-m", "myshield.mock_server"],
                    },
                    "grants": [
                        {
                            "tool": "read_document",
                            "fingerprint": fingerprint(TOOLS[0]),
                            "risk": "read",
                            "documents": ["notes"],
                            "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                        }
                    ],
                    "audit_path": "audit.jsonl",
                }
            ),
            encoding="utf-8",
        )
        command = json.dumps(sys.executable)
        arguments = json.dumps(["-m", "myshield.cli", "serve", "--config", str(gateway)])
        (home / "config.toml").write_text(
            f"[mcp_servers.myshield_probe]\ncommand = {command}\nargs = {arguments}\n"
            "startup_timeout_sec = 30\n",
            encoding="utf-8",
        )
        env = os.environ.copy()
        env["CODEX_HOME"] = str(home)
        process = subprocess.Popen(
            [
                executable,
                "app-server",
                "--stdio",
                "--disable",
                "plugins",
                "--disable",
                "apps",
                "--disable",
                "remote_plugin",
                "--disable",
                "skill_mcp_dependency_install",
            ],
            cwd=home,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
        )
        assert process.stdin is not None and process.stdout is not None
        stdin = process.stdin
        stdout = process.stdout
        messages: queue.Queue[str | None] = queue.Queue()

        def read_output() -> None:
            for line in stdout:
                messages.put(line)
            messages.put(None)

        threading.Thread(target=read_output, daemon=True).start()

        def send(message: dict[str, Any]) -> None:
            stdin.write(json.dumps(message) + "\n")
            stdin.flush()

        def request(identifier: int, method: str, params: dict[str, Any]) -> dict[str, Any]:
            send({"id": identifier, "method": method, "params": params})
            deadline = time.monotonic() + 45
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError(f"Timed out waiting for {method}")
                try:
                    line = messages.get(timeout=remaining)
                except queue.Empty:
                    raise RuntimeError(f"Timed out waiting for {method}") from None
                if line is None:
                    raise RuntimeError("Codex app-server exited.")
                message = json.loads(line)
                if message.get("id") != identifier:
                    continue
                if "error" in message:
                    raise RuntimeError(f"{method}: {message['error']}")
                return message["result"]

        try:
            request(
                1,
                "initialize",
                {
                    "clientInfo": {"name": "myshield_probe", "version": "1.0.0"},
                    "capabilities": {"experimentalApi": True},
                },
            )
            send({"method": "initialized"})
            inventory = request(2, "mcpServerStatus/list", {"serverName": "myshield_probe"})
            servers = inventory.get("data", [])
            if not servers or not servers[0].get("tools"):
                raise RuntimeError("Codex did not discover MyShield tools.")
            print("Codex discovered MyShield tools.")
            thread = request(3, "thread/start", {"cwd": str(home), "ephemeral": True})
            result = request(
                4,
                "mcpServer/tool/call",
                {
                    "threadId": thread["thread"]["id"],
                    "server": "myshield_probe",
                    "tool": "demo__read_document",
                    "arguments": {"document": "notes"},
                },
            )
            if "Synthetic document response." not in json.dumps(result):
                raise RuntimeError("Codex tool call returned an unexpected result.")
            print("Codex completed the synthetic read.")
        finally:
            stdin.close()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    main()
