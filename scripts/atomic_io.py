#!/usr/bin/env python3
"""Write a tracked file so that a killed run cannot leave it empty or half-written.

Measured, not assumed: a gate run on this box was interrupted while a page was being
written, and the page it was writing came back as 0 bytes. The next run then went red
with "figure ... appears on none of the surfaces that explain it" - a content diagnosis
for what was a truncation, which sent the reader looking at a figure that was correct.

`open(path, "w")` truncates the file first and fills it after, so everything between the
two is a window where the file on disk is a prefix of what it should be, or nothing at
all. This module closes that window: the text goes to a temporary file beside the target,
is flushed to the disk, and is moved onto the target with os.replace, which is atomic
within one filesystem. A reader - the next guard, git, a browser - sees either the old
file or the new one.

What this does not promise: that the write is durable against a power cut on a filesystem
that ignores fsync. It promises the target is never observed as a partial write.
"""

from __future__ import annotations

import os
import tempfile


def write_text(path: str, text: str, encoding: str = "utf-8") -> None:
    """Replace `path` with `text`, atomically, keeping the file's mode."""
    path = os.path.abspath(str(path))
    directory = os.path.dirname(path) or "."
    mode = None
    try:
        mode = os.stat(path).st_mode & 0o777
    except FileNotFoundError:
        mode = 0o644
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".atomic-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

def write_bytes(path: str, data: bytes) -> None:
    """Replace `path` with `data`, atomically. Same window, same fix, for a binary asset.

    A favicon is 4 KB and is read by every browser that loads the page; a truncated one is
    not a broken page but a broken icon nobody notices until it is cached.
    """
    path = os.path.abspath(str(path))
    directory = os.path.dirname(path) or "."
    mode = None
    try:
        mode = os.stat(path).st_mode & 0o777
    except FileNotFoundError:
        mode = 0o644
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".atomic-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
