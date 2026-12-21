"""FastAPI dependencies and small shared helpers."""

from __future__ import annotations

from typing import TypedDict

from ad_attack_path_analyzer import __version__
from ad_attack_path_analyzer.config import Settings, get_settings


def get_settings_dep() -> Settings:
    return get_settings()


class AppMeta(TypedDict):
    name: str
    version: str
    capabilities: list[str]


def get_app_meta() -> AppMeta:
    settings = get_settings()
    # Only capabilities that exist today. Update alongside the code.
    return AppMeta(
        name=settings.app_name,
        version=__version__,
        capabilities=[
            "health",
            "meta",
            "dataset-validate",
            "dataset-list",
            "analysis-create",
            "analysis-list",
            "analysis-detail",
            "analysis-findings",
            "analysis-paths",
            "analysis-reports",
        ],
    )


def get_store():
    """Build an AnalysisStore from current settings (per-request, cheap)."""
    from ad_attack_path_analyzer.storage import AnalysisStore

    settings = get_settings()
    return AnalysisStore(settings.data_dir, settings.reports_dir)
