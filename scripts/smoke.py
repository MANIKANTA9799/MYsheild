"""Run a synthetic stdio smoke test without changing client configuration."""

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from myshield.client import gateway_client
from myshield.config import load_config


async def smoke(root: Path) -> None:
    config = load_config(Path(__file__).resolve().parents[1] / "examples/gateway.json")
    config.grants[0].expires_at = datetime.now(UTC) + timedelta(hours=1)
    audit = root / "audit.jsonl"
    config.audit_path = str(audit)
    path = root / "gateway.json"
    path.write_text(config.model_dump_json(), encoding="utf-8")
    async with gateway_client(path) as client:
        allowed = await client.call_tool("demo__read_document", {"document": "notes"})
        denied = await client.call_tool("demo__read_document", {"document": "other"})
        if allowed.is_error or not denied.is_error:
            raise RuntimeError("Unexpected gateway decision")
    records = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
    if not any(row["outcome"] == "completed" for row in records):
        raise RuntimeError("Missing completion audit")
    if not any(row["reason"] == "no_grant" for row in records):
        raise RuntimeError("Missing denial audit")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="myshield-smoke-") as directory:
        asyncio.run(smoke(Path(directory)))
    print("Synthetic stdio smoke test passed.")
