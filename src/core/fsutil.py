"""Filesystem helpers: crash-safe writes for config and state files."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Optional, Union

PathLike = Union[str, "os.PathLike[str]"]


def atomic_write_text(
    path: PathLike,
    text: str,
    *,
    encoding: str = "utf-8",
    mode: Optional[int] = None,
) -> None:
    """Write ``text`` to ``path`` so readers see the old file or the new one, never half.

    The data goes to a temp file in the same folder, is fsynced, then renamed
    over the target. ``mode`` sets permissions on the new file (for example
    ``0o600`` for files holding secrets); when omitted, an existing file keeps
    its permissions.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if mode is None and target.exists():
        mode = target.stat().st_mode & 0o777

    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding=encoding) as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None:
            os.chmod(tmp_name, mode)
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise

    # Persist the rename itself (best effort; not supported on every platform).
    try:
        dir_fd = os.open(str(target.parent), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def atomic_write_json(path: PathLike, data: Any, *, indent: int = 2, mode: Optional[int] = None, **dumps_kwargs: Any) -> None:
    """``json.dumps`` + :func:`atomic_write_text`, with a trailing newline."""
    atomic_write_text(path, json.dumps(data, indent=indent, **dumps_kwargs) + "\n", mode=mode)
