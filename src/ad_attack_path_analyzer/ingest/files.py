"""Bounded file reading for untrusted dataset files."""

from __future__ import annotations

from pathlib import Path

from ad_attack_path_analyzer.ingest import limits as limits_mod
from ad_attack_path_analyzer.ingest.errors import ErrorCode, IngestIssue, issue


class FileReadError(Exception):
    """A dataset file could not be read within the configured limits."""

    def __init__(self, issue: IngestIssue) -> None:
        super().__init__(issue.message)
        self.issue = issue


def read_dataset_file(path: str | Path,
                      limits: limits_mod.IngestLimits = limits_mod.DEFAULT_LIMITS) -> bytes:
    """Read a dataset file, refusing files beyond ``max_file_bytes``.

    The size is checked with ``stat`` before opening so oversized files are
    never even partially decoded.
    """
    p = Path(path)
    try:
        size = p.stat().st_size
    except OSError as exc:
        raise FileReadError(issue(
            ErrorCode.LIMIT_EXCEEDED, f"cannot stat file: {exc}", source=p.name,
        )) from exc
    if size > limits.max_file_bytes:
        raise FileReadError(issue(
            ErrorCode.LIMIT_EXCEEDED,
            f"file is {size} bytes, limit is {limits.max_file_bytes}",
            source=p.name,
        ))
    try:
        return p.read_bytes()
    except OSError as exc:
        raise FileReadError(issue(
            ErrorCode.LIMIT_EXCEEDED, f"cannot read file: {exc}", source=p.name,
        )) from exc
