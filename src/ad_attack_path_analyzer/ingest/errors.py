"""Structured validation errors for dataset ingestion.

Import is fail-closed: any error-level issue means no dataset is produced.
Issues carry provenance (source file, record index, object id) but never
quote arbitrary content from the dataset, which is untrusted.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel


class ErrorCode(StrEnum):
    MALFORMED_JSON = "malformed_json"
    LIMIT_EXCEEDED = "limit_exceeded"
    UNSUPPORTED_FORMAT = "unsupported_format"
    UNSUPPORTED_ENTITY_TYPE = "unsupported_entity_type"
    MISSING_REQUIRED_FIELD = "missing_required_field"
    DUPLICATE_OBJECT_ID = "duplicate_object_id"
    UNKNOWN_RELATIONSHIP_TYPE = "unknown_relationship_type"
    DANGLING_REFERENCE = "dangling_reference"
    INVALID_FIELD_VALUE = "invalid_field_value"
    INVALID_RELATIONSHIP_ENDPOINT = "invalid_relationship_endpoint"
    EMPTY_DATASET = "empty_dataset"


class Severity(StrEnum):
    ERROR = "error"
    WARNING = "warning"


class IngestIssue(BaseModel):
    """One validation error or warning, anchored to its source record."""

    code: ErrorCode
    severity: Severity = Severity.ERROR
    message: str
    source_name: str | None = None
    record_index: int | None = None
    object_id: str | None = None
    field: str | None = None


def issue(
    code: ErrorCode,
    message: str,
    *,
    source: str,
    severity: Severity = Severity.ERROR,
    record_index: int | None = None,
    object_id: str | None = None,
    field: str | None = None,
) -> IngestIssue:
    """Shorthand constructor enforcing provenance on every issue."""
    return IngestIssue(
        code=code,
        severity=severity,
        message=message,
        source_name=source,
        record_index=record_index,
        object_id=object_id,
        field=field,
    )
