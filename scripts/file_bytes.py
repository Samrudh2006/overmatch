#!/usr/bin/env python3
"""Bytes as content: line endings normalised for text, raw bytes for a binary.

A Windows checkout with core.autocrlf=true holds CRLF where the blob holds LF, and git is
right to call those files clean. So any guard that hashes a file on disk and compares that
hash with one recorded in a commit has to hash the content, not the checkout's line
endings - otherwise every text file is reported as changed on the one platform nobody runs
locally. Measured in this repository before the fix: a checkout with CRLF in index.html
made check_build report "build.json describes 1 file(s) that no longer match the page",
and CRLF in banner.html, style.css, mech.js and app.js turned check_asset_stamps and
check_screenshots red as well.

A file with a NUL byte in its first 8 KB, or one that is not valid UTF-8, is compared as
raw bytes, so a PNG is never normalised into something nobody downloads.

This is the comparison the build stamp, the asset stamps and the screenshot manifest all
need, in one place: three copies of it is how a fix reaches one caller and not the others.
"""

from __future__ import annotations

import hashlib

BINARY_PROBE = 8192


def content(data: bytes) -> bytes:
    """The bytes with line endings normalised, or the bytes themselves for a binary."""
    if b"\0" in data[:BINARY_PROBE]:
        return data
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return data
    return data.replace(b"\r\n", b"\n")


def read(path: str) -> bytes:
    with open(path, "rb") as fh:
        return content(fh.read())


def sha256(path: str) -> str:
    return hashlib.sha256(read(path)).hexdigest()
