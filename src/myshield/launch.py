"""Prepare trusted stdio launches and optionally verify executable bytes."""

import hashlib
import hmac
import sys
from pathlib import Path

from myshield.config import ServerConfig


class LaunchIntegrityError(ValueError):
    """The configured executable could not be verified."""


def prepare_executable(server: ServerConfig) -> str:
    executable = sys.executable if server.command == "{python}" else server.command
    if server.executable_sha256 is None:
        return executable
    path = Path(executable)
    if not path.is_absolute() or not path.is_file():
        raise LaunchIntegrityError("Pinned executable must be an absolute file")
    try:
        with path.open("rb") as source:
            actual = hashlib.file_digest(source, "sha256").hexdigest()
    except OSError:
        raise LaunchIntegrityError("Pinned executable could not be read") from None
    if not hmac.compare_digest(actual, server.executable_sha256):
        raise LaunchIntegrityError("Pinned executable hash differs")
    return executable
