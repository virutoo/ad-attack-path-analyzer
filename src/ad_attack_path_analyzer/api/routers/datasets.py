"""Dataset endpoints: validate uploads and list imported datasets.

Files are treated as untrusted input: uploads are size-limited, parsed
as JSON only, and never executed. Validation does not persist anything;
persistence happens only through ``POST /api/analyses``.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from pydantic import BaseModel

from ad_attack_path_analyzer.api.deps import get_settings_dep, get_store
from ad_attack_path_analyzer.api.schemas import DatasetInfo, DatasetListResponse
from ad_attack_path_analyzer.api.uploads import read_bounded_upload
from ad_attack_path_analyzer.ingest.errors import IngestIssue
from ad_attack_path_analyzer.ingest.importer import InventorySummary, import_files
from ad_attack_path_analyzer.ingest.limits import IngestLimits
from ad_attack_path_analyzer.storage import AnalysisStore

# B008: FastAPI's dependency-injection style requires calls in defaults.
# ruff: noqa: B008

router = APIRouter(prefix="/api/datasets", tags=["datasets"])

_MAX_FILES_PER_REQUEST = 10


class DatasetValidationReport(BaseModel):
    valid: bool
    summary: InventorySummary | None
    errors: list[IngestIssue]
    warnings: list[IngestIssue]


@router.post("/validate", response_model=DatasetValidationReport)
async def validate_dataset(
    files: list[UploadFile] = File(...),
    settings=Depends(get_settings_dep),
) -> DatasetValidationReport:
    if len(files) > _MAX_FILES_PER_REQUEST:
        raise HTTPException(status_code=413, detail="too many files in one request")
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
    return DatasetValidationReport(
        valid=result.valid,
        summary=result.summary,
        errors=result.errors,
        warnings=result.warnings,
    )


@router.get("", response_model=DatasetListResponse)
def list_datasets(
    store: AnalysisStore = Depends(get_store),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
) -> DatasetListResponse:
    items = store.list_datasets()
    total = len(items)
    window = items[offset: offset + limit]
    return DatasetListResponse(
        items=[DatasetInfo.model_validate(i) for i in window],
        total=total,
    )
