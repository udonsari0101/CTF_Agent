"""Bounded check for a candidate copied verbatim from challenge inputs.

This cannot prove a candidate is correct. It only identifies the common case
where an endpoint-backed challenge ships a placeholder flag in its source.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path


MAX_FILES = 4096
MAX_ENTRIES = 4 * MAX_FILES
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 128 * 1024 * 1024
READ_BYTES = 64 * 1024


@dataclass(frozen=True)
class LiteralScan:
    """Exact-byte match and coverage of the bounded negative source scan.

    ``complete`` only describes exact UTF-8 byte coverage when ``found`` is
    false; it says nothing about Flag authenticity or remote acceptance.
    A positive match is decisive even if other files were not scanned.
    """

    found: bool
    complete: bool
    origin: str | None = None


def _contains_literal(
    path: str, needle: bytes, *, expected_size: int, scan_bytes: int
) -> bool | None:
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        descriptor = os.open(path, flags)
    except OSError:
        return None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size != expected_size:
            return None
        overlap = b""
        read_bytes = 0
        while read_bytes < scan_bytes:
            chunk = os.read(descriptor, min(READ_BYTES, scan_bytes - read_bytes))
            if not chunk:
                return None
            read_bytes += len(chunk)
            window = overlap + chunk
            if needle in window:
                return True
            overlap = window[-(len(needle) - 1):] if len(needle) > 1 else b""
        if scan_bytes < expected_size:
            return None
        return None if os.read(descriptor, 1) else False
    except OSError:
        return None
    finally:
        os.close(descriptor)


def scan_supplied_inputs(
    workdir: Path,
    candidate: str,
    description: str = "",
    *,
    attachments_root: Path | None = None,
) -> LiteralScan:
    """Check immutable raw/extracted inputs, never model-created work files.

    The scan is deliberately bounded so a large disk image cannot delay a
    solver handoff. A negative result means only that no bounded literal was
    found; it is not evidence that the candidate is genuine. For a negative
    result, ``complete`` covers the description and exact UTF-8 bytes in
    regular files under ``attachments`` and ``extracted``. Symlinks and other
    file types are deliberately excluded from this coverage definition.
    Production passes the trusted read-only attachment source because its
    workspace attachment entries are symlinks to that source.
    """

    needle = candidate.encode("utf-8")
    if not needle:
        return LiteralScan(False, False)
    if needle in description.encode("utf-8"):
        return LiteralScan(True, True, "description")
    files = 0
    entries_seen = 0
    directories = 0
    total_bytes = 0
    complete = True
    for origin in ("attachments", "extracted"):
        source = (
            Path(attachments_root)
            if origin == "attachments" and attachments_root is not None
            else workdir / origin
        )
        stack = [source]
        while stack:
            if entries_seen >= MAX_ENTRIES or directories >= MAX_FILES:
                complete = False
                break
            directory = stack.pop()
            directories += 1
            try:
                with os.scandir(directory) as entries:
                    for entry in entries:
                        if entries_seen >= MAX_ENTRIES:
                            complete = False
                            break
                        entries_seen += 1
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                if directories + len(stack) < MAX_FILES:
                                    stack.append(Path(entry.path))
                                else:
                                    complete = False
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            size = entry.stat(follow_symlinks=False).st_size
                        except OSError:
                            complete = False
                            continue
                        if files >= MAX_FILES:
                            complete = False
                            break
                        files += 1
                        remaining = MAX_TOTAL_BYTES - total_bytes
                        scan_bytes = min(size, MAX_FILE_BYTES, remaining)
                        if scan_bytes < size:
                            complete = False
                        if size > 0 and scan_bytes == 0:
                            continue
                        total_bytes += scan_bytes
                        match = _contains_literal(
                            entry.path, needle,
                            expected_size=size, scan_bytes=scan_bytes,
                        )
                        if match is True:
                            return LiteralScan(True, True, origin)
                        if match is None:
                            complete = False
            except FileNotFoundError:
                if directory != source:
                    complete = False
            except OSError:
                complete = False
                continue
    return LiteralScan(False, complete)


def literal_in_supplied_inputs(workdir: Path, candidate: str, description: str = "") -> bool:
    """Compatibility wrapper. A negative match does not establish a full scan."""

    return scan_supplied_inputs(workdir, candidate, description).found


__all__ = ["LiteralScan", "literal_in_supplied_inputs", "scan_supplied_inputs"]
