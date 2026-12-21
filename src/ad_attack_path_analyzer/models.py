"""Pydantic models shared by the API and analysis engine.

Only models needed by the current scaffold (health/meta) live here.
Graph object models arrive with the import adapters.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    """Response of ``GET /api/health``."""

    status: Literal["ok"] = "ok"
    version: str
    timestamp: datetime


class MetaResponse(BaseModel):
    """Response of ``GET /api/meta``."""

    name: str
    version: str
    capabilities: list[str] = Field(default_factory=list)


def utc_now() -> datetime:
    return datetime.now(UTC)
