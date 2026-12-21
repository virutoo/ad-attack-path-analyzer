"""Helpers for bounded reads of multipart uploads."""

from __future__ import annotations

from fastapi import UploadFile


async def read_bounded_upload(upload: UploadFile, max_bytes: int) -> bytes:
    """Read at most one byte beyond the allowed size to detect overflow.

    Starlette's multipart parser may spool an upload to disk, but an
    unbounded ``UploadFile.read()`` would still copy the entire file into
    application memory before a size check.
    """
    return await upload.read(max_bytes + 1)
