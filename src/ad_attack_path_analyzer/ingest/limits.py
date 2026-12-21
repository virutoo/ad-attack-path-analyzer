"""Resource limits for untrusted dataset files."""

from __future__ import annotations

from pydantic import BaseModel, Field


class IngestLimits(BaseModel):
    """Bounded sizes so untrusted input cannot exhaust memory.

    Files are read in binary and size-checked *before* any decode, and
    record counts are checked while iterating arrays.
    """

    max_file_bytes: int = Field(default=64 * 1024 * 1024, gt=0)
    max_records_per_type: int = Field(default=100_000, gt=0)
    max_relationships: int = Field(default=500_000, gt=0)
    max_object_id_length: int = Field(default=200, gt=0)
    max_name_length: int = Field(default=256, gt=0)


DEFAULT_LIMITS = IngestLimits()
