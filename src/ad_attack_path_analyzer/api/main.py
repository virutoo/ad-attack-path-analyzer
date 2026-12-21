"""FastAPI application factory and entrypoint.

Run with: ``adapa-serve`` or ``uvicorn ad_attack_path_analyzer.api.main:app``.

The development API is intended for local use: it binds to 127.0.0.1 by
default, has no authentication, and CORS is limited to the local
frontend dev origins. Do not expose it to untrusted networks. See
docs/api.md.
"""

from __future__ import annotations

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from ad_attack_path_analyzer import __version__
from ad_attack_path_analyzer.api.routers import analyses, datasets, health
from ad_attack_path_analyzer.config import get_settings

settings = get_settings()


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        description=(
            "Offline-first Active Directory attack path analysis. "
            "Read-only: imports datasets, never connects to a live domain. "
            "Development API for local use — no authentication; do not "
            "expose publicly."
        ),
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )
    app.include_router(health.router)
    app.include_router(datasets.router)
    app.include_router(analyses.router)
    return app


app = create_app()


def run() -> None:
    """Console-script entrypoint (``adapa-serve``)."""
    uvicorn.run(
        "ad_attack_path_analyzer.api.main:app",
        host=settings.host,
        port=settings.port,
        reload=False,
    )


if __name__ == "__main__":
    run()
