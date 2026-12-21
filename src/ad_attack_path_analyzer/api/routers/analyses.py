"""Analysis endpoints: create, inspect, and download reports.

``POST /api/analyses`` runs the deterministic analysis service over
uploaded files and persists the result; the GET endpoints serve stored
results only — they never re-run analysis and never accept filesystem
paths. Report downloads use FileResponse against store-validated paths.
"""

from __future__ import annotations

import datetime as dt

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse

from ad_attack_path_analyzer.analysis import analyze_files
from ad_attack_path_analyzer.api.deps import get_settings_dep, get_store
from ad_attack_path_analyzer.api.schemas import (
    MAX_PAGE_SIZE,
    AnalysisCreateResponse,
    AnalysisDetail,
    AnalysisInfo,
    AnalysisListResponse,
    FindingPage,
    PathPage,
    ReportMeta,
)
from ad_attack_path_analyzer.api.uploads import read_bounded_upload
from ad_attack_path_analyzer.ingest.importer import import_files
from ad_attack_path_analyzer.ingest.limits import IngestLimits
from ad_attack_path_analyzer.reporting import render_html, render_json
from ad_attack_path_analyzer.rules.config import AnalysisConfig
from ad_attack_path_analyzer.storage import AnalysisStore, new_analysis_id

# ruff: noqa: B008

router = APIRouter(prefix="/api/analyses", tags=["analyses"])

_MAX_FILES_PER_REQUEST = 10


def _now() -> str:
    return dt.datetime.now(dt.UTC).isoformat()


@router.post("", response_model=AnalysisCreateResponse, status_code=201)
async def create_analysis(
    files: list[UploadFile] = File(...),
    config_json: str = Form(default=""),
    settings=Depends(get_settings_dep),
    store: AnalysisStore = Depends(get_store),
) -> AnalysisCreateResponse:
    if len(files) > _MAX_FILES_PER_REQUEST:
        raise HTTPException(status_code=413, detail="too many files in one request")
    try:
        config = (AnalysisConfig.model_validate_json(config_json)
                  if config_json else AnalysisConfig())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"invalid config: {exc}") from exc
    limits = IngestLimits(max_file_bytes=settings.max_upload_bytes)
    payloads: list[tuple[str, bytes]] = []
    for f in files:
        data = await read_bounded_upload(f, limits.max_file_bytes)
        if len(data) > limits.max_file_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"file '{f.filename}' exceeds the {limits.max_file_bytes} byte limit",
            )
        payloads.append((f.filename or "<unnamed>", data))

    result = import_files(payloads, limits)
    if not result.valid:
        # 422 with structured ingest errors; nothing is persisted.
        raise HTTPException(status_code=422, detail={
            "error": "dataset_invalid",
            "errors": [e.model_dump() for e in result.errors],
            "warnings": [w.model_dump() for w in result.warnings],
        })

    analysis_id = new_analysis_id()
    created = _now()
    report = analyze_files(payloads, config, limits)
    doc = {
        "analysis_id": analysis_id,
        "created_at": created,
        "config": config.model_dump(mode="json"),
        "summary": result.summary.model_dump() if result.summary else None,
        "findings": [f.model_dump(mode="json") for f in report.findings_sorted],
        "paths": report.paths,
        "warnings": [w.model_dump() for w in result.warnings],
    }
    store.save_dataset(analysis_id, payloads, {
        "analysis_id": analysis_id,
        "created_at": created,
        "source_files": [name for name, _ in payloads],
        "source_format": result.summary.source_format if result.summary else None,
        "summary": result.summary.model_dump() if result.summary else None,
    })
    store.save_analysis(analysis_id, doc)
    store.save_report(analysis_id, "report.json", render_json(doc))
    store.save_report(analysis_id, "report.html", render_html(doc))
    return AnalysisCreateResponse(
        analysis_id=analysis_id,
        created_at=created,
        findings_count=len(doc["findings"]),
        paths_count=len(doc["paths"]),
        warnings=result.warnings,
    )


def _load_or_404(store: AnalysisStore, analysis_id: str) -> dict:
    doc = store.load_analysis(analysis_id)
    if doc is None:
        raise HTTPException(status_code=404, detail="analysis not found")
    return doc


@router.get("", response_model=AnalysisListResponse)
def list_analyses(
    store: AnalysisStore = Depends(get_store),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=MAX_PAGE_SIZE),
) -> AnalysisListResponse:
    items = store.list_analyses()
    total = len(items)
    window = items[offset: offset + limit]
    return AnalysisListResponse(
        items=[AnalysisInfo.model_validate(i) for i in window],
        total=total,
    )


@router.get("/{analysis_id}", response_model=AnalysisDetail)
def get_analysis(
    analysis_id: str,
    store: AnalysisStore = Depends(get_store),
) -> AnalysisDetail:
    if not _valid_id_or_404(analysis_id):
        raise HTTPException(status_code=404, detail="analysis not found")
    return AnalysisDetail.model_validate(_load_or_404(store, analysis_id))


@router.get("/{analysis_id}/findings", response_model=FindingPage)
def get_findings(
    analysis_id: str,
    store: AnalysisStore = Depends(get_store),
    severity: str | None = Query(default=None),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=MAX_PAGE_SIZE),
) -> FindingPage:
    if not _valid_id_or_404(analysis_id):
        raise HTTPException(status_code=404, detail="analysis not found")
    doc = _load_or_404(store, analysis_id)
    findings = doc.get("findings", [])
    if severity:
        findings = [f for f in findings if f.get("severity") == severity]
        if not findings and severity not in _KNOWN_SEVERITIES:
            raise HTTPException(status_code=422,
                                detail=f"unknown severity '{severity}'")
    total = len(findings)
    window = findings[offset: offset + limit]
    return FindingPage(analysis_id=analysis_id, total=total,
                       offset=offset, limit=limit,
                       items=[_finding_model(f) for f in window])


_KNOWN_SEVERITIES = {"critical", "high", "medium", "low", "info"}


def _valid_id_or_404(analysis_id: str) -> bool:
    from ad_attack_path_analyzer.storage import is_valid_id
    return is_valid_id(analysis_id)


def _finding_model(f: dict):
    from ad_attack_path_analyzer.rules.base import Finding
    return Finding.model_validate(f)


@router.get("/{analysis_id}/paths", response_model=PathPage)
def get_paths(
    analysis_id: str,
    store: AnalysisStore = Depends(get_store),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=MAX_PAGE_SIZE),
) -> PathPage:
    if not _valid_id_or_404(analysis_id):
        raise HTTPException(status_code=404, detail="analysis not found")
    doc = _load_or_404(store, analysis_id)
    paths = doc.get("paths", [])
    total = len(paths)
    window = paths[offset: offset + limit]
    return PathPage(analysis_id=analysis_id, total=total,
                    offset=offset, limit=limit, items=window)


@router.get("/{analysis_id}/reports/{kind}", response_model=None)
def download_report(
    analysis_id: str,
    kind: str,
    store: AnalysisStore = Depends(get_store),
):
    if not _valid_id_or_404(analysis_id):
        raise HTTPException(status_code=404, detail="analysis not found")
    if kind not in ("json", "html"):
        raise HTTPException(status_code=422, detail="report kind must be 'json' or 'html'")
    if store.load_analysis(analysis_id) is None:
        raise HTTPException(status_code=404, detail="analysis not found")
    path = store.report_path(analysis_id, f"report.{kind}")
    if not path.is_file():
        raise HTTPException(status_code=404, detail="report not found")
    media = "application/json" if kind == "json" else "text/html"
    return FileResponse(path, media_type=media,
                        filename=f"analysis-{analysis_id[:8]}.{kind}")


@router.get("/{analysis_id}/reports/{kind}/meta", response_model=ReportMeta)
def report_meta(
    analysis_id: str,
    kind: str,
    store: AnalysisStore = Depends(get_store),
) -> ReportMeta:
    if not _valid_id_or_404(analysis_id):
        raise HTTPException(status_code=404, detail="analysis not found")
    if kind not in ("json", "html"):
        raise HTTPException(status_code=422, detail="report kind must be 'json' or 'html'")
    path = store.report_path(analysis_id, f"report.{kind}")
    return ReportMeta(
        analysis_id=analysis_id, kind=kind,  # type: ignore[arg-type]
        generated=path.is_file(),
        size_bytes=path.stat().st_size if path.is_file() else 0,
    )
