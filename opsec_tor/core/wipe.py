"""Secure deletion: multi-pass overwrite of files and directories."""
from __future__ import annotations

import os
import secrets
import shutil
from pathlib import Path
from typing import Callable

CHUNK = 1024 * 1024


class WipeError(Exception):
    pass


def _overwrite_file(path: Path, passes: int, progress: Callable[[float], None] | None) -> None:
    size = path.stat().st_size
    if size == 0:
        return
    with open(path, "r+b", buffering=0) as fh:
        for p in range(passes):
            fh.seek(0)
            remaining = size
            while remaining > 0:
                n = min(CHUNK, remaining)
                if p == 0:
                    fh.write(os.urandom(n))
                elif p == 1:
                    fh.write(b"\x00" * n)
                else:
                    fh.write(os.urandom(n))
                remaining -= n
                if progress:
                    progress((p + (size - remaining) / size) / passes)
            fh.flush()
            os.fsync(fh.fileno())
    # Rename to a random name before unlinking to drop the revealing filename.
    try:
        junk = path.with_name(secrets.token_hex(12) + ".tmp")
        os.replace(path, junk)
        path = junk
    except OSError:
        pass
    try:
        os.unlink(path)
    except OSError as exc:
        raise WipeError(f"cannot remove {path}: {exc}") from exc


def wipe_file(path: str | os.PathLike, passes: int = 3,
              progress: Callable[[float], None] | None = None) -> None:
    p = Path(path)
    if not p.is_file() and not p.is_symlink():
        raise WipeError(f"not a file: {p}")
    if passes < 1:
        raise WipeError("passes must be >= 1")
    if p.is_symlink():
        p.unlink()
        return
    if p.stat().st_size == 0:
        p.unlink()
        if progress:
            progress(1.0)
        return
    _overwrite_file(p, passes, progress)


def wipe_path(path: str | os.PathLike, passes: int = 3,
              progress: Callable[[float], None] | None = None) -> int:
    """Wipe a file or a directory tree. Returns number of files wiped."""
    root = Path(path)
    if not root.exists() and not root.is_symlink():
        raise WipeError(f"path does not exist: {root}")
    if root.is_file() or root.is_symlink():
        wipe_file(root, passes, progress)
        return 1
    files = sorted((x for x in root.rglob("*") if x.is_file() and not x.is_symlink()), reverse=True)
    links = [x for x in root.rglob("*") if x.is_symlink()]
    total = len(files) + len(links) or 1
    done = 0
    for f in files:
        wipe_file(f, passes, None)
        done += 1
        if progress:
            progress(done / total)
    for ln in links:
        try:
            ln.unlink()
        except OSError:
            pass
        done += 1
        if progress:
            progress(done / total)
    for d in sorted((x for x in root.rglob("*") if x.is_dir()), reverse=True):
        try:
            d.rmdir()
        except OSError:
            pass
    shutil.rmtree(root, ignore_errors=True)
    if root.exists():
        raise WipeError(f"could not fully remove {root}")
    return len(files)


def wipe_free_space(path: str | os.PathLike, passes: int = 1,
                    progress: Callable[[float], None] | None = None,
                    max_bytes: int | None = None) -> int:
    """Fill free space on the volume with random data, then delete the filler file."""
    root = Path(path)
    if root.is_file():
        root = root.parent
    root.mkdir(parents=True, exist_ok=True)
    total_written = 0
    for p in range(passes):
        filler = root / f".wipe_{secrets.token_hex(8)}.bin"
        written = 0
        try:
            with open(filler, "xb", buffering=0) as fh:
                while True:
                    if max_bytes is not None and written >= max_bytes:
                        break
                    n = CHUNK if max_bytes is None else min(CHUNK, max_bytes - written)
                    try:
                        fh.write(os.urandom(n))
                    except OSError:
                        break
                    written += n
                    total_written += n
                    if progress:
                        progress(min(written / (max_bytes or (written + 1)), 1.0))
                try:
                    fh.flush()
                    os.fsync(fh.fileno())
                except OSError:
                    pass
        finally:
            try:
                os.unlink(filler)
            except OSError:
                pass
    return total_written
