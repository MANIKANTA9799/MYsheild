"""Trusted local file helpers. Parent directories must be administrator-controlled."""

import os
import stat
from pathlib import Path
from uuid import UUID


def require_private_file(path: Path) -> None:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Storage must be a regular local file")
    if os.name != "nt" and stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise ValueError("Storage must be accessible only to its owner")


def require_session_id(session: str) -> None:
    parsed = UUID(session)
    if parsed.version != 4 or str(parsed) != session:
        raise ValueError("Invalid gateway session")


def local_path(base: Path, value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else base / path
