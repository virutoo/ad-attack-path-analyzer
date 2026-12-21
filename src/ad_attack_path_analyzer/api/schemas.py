"""Pydantic request/response schemas for the analysis API.

Documented in docs/api.md. Pagination is offset-based with hard caps so
large finding/path responses stay bounded.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from ad_attack_path_analyzer.ingest.errors import IngestIssue
from ad_attack_path_analyzer.rules.base import Finding

MAX_PAGE_SIZE = 200


class DatasetInfo(BaseModel):
    """One stored imported dataset."""

    analysis_id: str
    created_at: datetime | None = None
    source_files: list[str] = Field(default_factory=list)
    source_format: str | None = None
    summary: dict | None = None


class DatasetListResponse(BaseModel):
    items: list[DatasetInfo]
    total: int


class AnalysisCreateResponse(BaseModel):
    analysis_id: str
    created_at: datetime
    findings_count: int
    paths_count: int
    errors: list[IngestIssue] = Field(default_factory=list)
    warnings: list[IngestIssue] = Field(default_factory=list)


class AnalysisInfo(BaseModel):
    analysis_id: str
    created_at: datetime | None = None
    findings_count: int = 0
    paths_count: int = 0
    summary: dict | None = None


class AnalysisListResponse(BaseModel):
    items: list[AnalysisInfo]
    total: int


class AnalysisDetail(BaseModel):
    """Full stored analysis: metadata, summary, findings, and paths."""

    analysis_id: str
    created_at: datetime | None = None
    config: dict = Field(default_factory=dict)
    summary: dict | None = None
    findings: list[Finding]
    paths: list[AttackPath]
    warnings: list[IngestIssue] = Field(default_factory=list)


class FindingPage(BaseModel):
    analysis_id: str
    total: int
    offset: int
    limit: int
    items: list[Finding]


class AttackPath(BaseModel):
    """One modeled path: nodes, edges, and per-edge provenance."""

    source_id: str
    target_id: str
    hops: int
    edge_types: list[str]
    node_ids: list[str]
    evidence: list[dict] = Field(default_factory=list)


class PathPage(BaseModel):
    analysis_id: str
    total: int
    offset: int
    limit: int
    items: list[AttackPath]


class ReportMeta(BaseModel):
    """Metadata about a stored report artifact."""

    analysis_id: str
    kind: Literal["json", "html"]
    generated: bool
    size_bytes: int
