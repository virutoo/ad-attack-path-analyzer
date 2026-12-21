"""Application configuration.

Values can be overridden with environment variables (prefix ``ADAPA_``),
e.g. ``ADAPA_HOST=0.0.0.0``. A ``config.example.toml`` documents the keys;
the API reads env vars only — the TOML file is an example for operators.
"""

from __future__ import annotations

import os
from functools import lru_cache

from pydantic import BaseModel, Field


class Settings(BaseModel):
    """Runtime settings for the API server."""

    app_name: str = "AD Attack Path Analyzer"
    host: str = "127.0.0.1"
    port: int = 8000
    # Comma-separated origins; "*" allows all (dev only).
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    max_upload_bytes: int = Field(default=50 * 1024 * 1024, gt=0)
    data_dir: str = "data"
    reports_dir: str = "reports"

    @property
    def cors_origin_list(self) -> list[str]:
        if self.cors_origins.strip() == "*":
            return ["*"]
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


def _env(name: str, default: str) -> str:
    return os.environ.get(f"ADAPA_{name.upper()}", default)


@lru_cache
def get_settings() -> Settings:
    """Build settings once per process, layered over environment overrides."""
    return Settings(
        host=_env("host", "127.0.0.1"),
        port=int(_env("port", "8000")),
        cors_origins=_env("cors_origins", "http://localhost:5173,http://127.0.0.1:5173"),
        max_upload_bytes=int(_env("max_upload_bytes", str(50 * 1024 * 1024))),
        data_dir=_env("data_dir", "data"),
        reports_dir=_env("reports_dir", "reports"),
    )
