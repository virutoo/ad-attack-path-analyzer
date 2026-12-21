"""Health and metadata endpoints."""

from __future__ import annotations

from fastapi import APIRouter

from ad_attack_path_analyzer import __version__
from ad_attack_path_analyzer.api.deps import get_app_meta
from ad_attack_path_analyzer.models import HealthResponse, MetaResponse, utc_now

router = APIRouter(prefix="/api", tags=["health"])


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(status="ok", version=__version__, timestamp=utc_now())


@router.get("/meta", response_model=MetaResponse)
def meta() -> MetaResponse:
    return MetaResponse(**get_app_meta())
