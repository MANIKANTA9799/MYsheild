import hashlib
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from myshield.config import ServerConfig
from myshield.launch import LaunchIntegrityError, prepare_executable


def test_unpinned_launch_preserves_existing_command() -> None:
    assert prepare_executable(ServerConfig(id="demo", command="some-server")) == "some-server"
    assert prepare_executable(ServerConfig(id="demo", command="{python}")) == sys.executable


def test_pinned_launch_verifies_bytes_and_rejects_changes(tmp_path: Path) -> None:
    executable = tmp_path / "server"
    executable.write_bytes(b"synthetic executable")
    digest = hashlib.sha256(executable.read_bytes()).hexdigest()
    config = ServerConfig(id="demo", command=str(executable), executable_sha256=digest)
    assert prepare_executable(config) == str(executable)
    executable.write_bytes(b"changed executable")
    with pytest.raises(LaunchIntegrityError):
        prepare_executable(config)


def test_pin_requires_absolute_existing_file(tmp_path: Path) -> None:
    for command in ("server", str(tmp_path / "missing")):
        config = ServerConfig(id="demo", command=command, executable_sha256="0" * 64)
        with pytest.raises(LaunchIntegrityError):
            prepare_executable(config)


def test_pin_format_is_validated() -> None:
    with pytest.raises(ValidationError):
        ServerConfig(id="demo", command="server", executable_sha256="invalid")


def test_integrity_failure_prevents_spawn(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    from myshield.cli import run
    from myshield.config import load_config

    config = load_config(Path(__file__).resolve().parents[2] / "examples" / "gateway.json")
    executable = tmp_path / "server"
    executable.write_bytes(b"changed")
    config.server.command = str(executable)
    config.server.executable_sha256 = "0" * 64

    def unexpected_spawn(*args: object, **kwargs: object) -> None:
        raise AssertionError("Server must not start")

    monkeypatch.setattr("myshield.cli.stdio_client", unexpected_spawn)
    with pytest.raises(LaunchIntegrityError):
        asyncio.run(run("inspect", config, tmp_path))
