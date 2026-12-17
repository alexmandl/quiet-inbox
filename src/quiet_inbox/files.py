"""Helpers that write files readable only by the current user (0600)."""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Union

PathLike = Union[str, "os.PathLike[str]"]

PRIVATE_FILE_MODE = 0o600
PRIVATE_DIR_MODE = 0o700


def ensure_private_dir(path: PathLike) -> Path:
    """Create a directory (and parents) with 0700 when it does not exist yet.

    Existing directories are left untouched so we never change permissions of
    folders the user already owns, such as the working directory.
    """
    p = Path(path)
    missing = []
    probe = p
    while not probe.exists():
        missing.append(probe)
        probe = probe.parent
    for directory in reversed(missing):
        try:
            directory.mkdir(mode=PRIVATE_DIR_MODE)
            os.chmod(directory, PRIVATE_DIR_MODE)
        except FileExistsError:
            pass  # created concurrently by another run
    return p


def tighten_permissions(path: PathLike) -> bool:
    """Make an existing secret file private (0600). Returns True if it changed."""
    p = Path(path)
    if p.exists() and (p.stat().st_mode & 0o077):
        os.chmod(p, PRIVATE_FILE_MODE)
        return True
    return False


def write_private_text(path: PathLike, text: str) -> Path:
    """Atomically write text to path with 0600 permissions.

    The temporary file gets an unpredictable name from mkstemp (created 0600)
    and is moved into place with os.replace.
    """
    target = Path(path)
    ensure_private_dir(target.parent)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, PRIVATE_FILE_MODE)
        os.replace(tmp, target)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    os.chmod(target, PRIVATE_FILE_MODE)
    return target


def write_private_json(path: PathLike, data: Any) -> Path:
    return write_private_text(path, json.dumps(data, indent=2, sort_keys=True) + "\n")


def read_json(path: PathLike) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def file_mode(path: PathLike) -> int:
    return os.stat(path).st_mode & 0o777
