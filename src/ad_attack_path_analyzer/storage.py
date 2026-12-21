"""Local persistence for analyses, imported datasets, and reports.

MVP strategy, documented in docs/api.md:

- Imported dataset files: ``<data_dir>/uploads/<analysis_id>/files/``
  (renamed to ``file<N>.json`` — original upload names are metadata only
  and never used as filesystem paths).
- Analysis results and generated reports:
  ``<reports_dir>/<analysis_id>/`` (``analysis.json``, ``report.json``,
  ``report.html``).

Datasets and reports therefore live in separate trees. Analysis ids are
UUID4 strings; every id is format-validated and every path is resolved
and containment-checked against its root, so no API-supplied string can
escape the storage directories.
"""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path

_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def new_analysis_id() -> str:
    return str(uuid.uuid4())


def is_valid_id(analysis_id: str) -> bool:
    return bool(_ID_RE.fullmatch(analysis_id))


def _contained(base: Path, candidate: Path) -> Path:
    resolved = candidate.resolve()
    root = base.resolve()
    if not str(resolved).startswith(str(root) + "/"):
        raise ValueError("path escapes storage root")
    return resolved


class AnalysisStore:
    """File-backed store. All ids must pass :func:`is_valid_id`."""

    def __init__(self, data_dir: str | Path, reports_dir: str | Path) -> None:
        self.data_dir = Path(data_dir)
        self.reports_dir = Path(reports_dir)

    # ------------------------------------------------------------ helpers --
    def _uploads_dir(self, analysis_id: str) -> Path:
        if not is_valid_id(analysis_id):
            raise ValueError("invalid analysis id")
        return _contained(self.data_dir, self.data_dir / "uploads" / analysis_id)

    def _reports_dir(self, analysis_id: str) -> Path:
        if not is_valid_id(analysis_id):
            raise ValueError("invalid analysis id")
        return _contained(self.reports_dir, self.reports_dir / analysis_id)

    @staticmethod
    def _write_json(path: Path, doc: dict) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(path)

    @staticmethod
    def _read_json(path: Path) -> dict | None:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    # ------------------------------------------------------------ dataset --
    def save_dataset(self, analysis_id: str, files: list[tuple[str, bytes]],
                     meta: dict) -> None:
        uploads = self._uploads_dir(analysis_id)
        files_dir = uploads / "files"
        files_dir.mkdir(parents=True, exist_ok=True)
        stored: list[str] = []
        for i, (_original_name, raw) in enumerate(files):
            target = _contained(files_dir, files_dir / f"file{i}.json")
            target.write_bytes(raw)
            stored.append(target.name)
        self._write_json(uploads / "meta.json", {**meta, "stored_files": stored})

    def list_datasets(self) -> list[dict]:
        root = self.data_dir / "uploads"
        if not root.is_dir():
            return []
        out = []
        for d in sorted(root.iterdir()):
            if not d.is_dir() or not is_valid_id(d.name):
                continue
            meta = self._read_json(d / "meta.json")
            if meta:
                out.append(meta)
        return out

    def dataset_meta(self, analysis_id: str) -> dict | None:
        return self._read_json(self._uploads_dir(analysis_id) / "meta.json")

    # ----------------------------------------------------------- analysis --
    def save_analysis(self, analysis_id: str, doc: dict) -> None:
        self._write_json(self._reports_dir(analysis_id) / "analysis.json", doc)

    def load_analysis(self, analysis_id: str) -> dict | None:
        return self._read_json(self._reports_dir(analysis_id) / "analysis.json")

    def list_analyses(self) -> list[dict]:
        if not self.reports_dir.is_dir():
            return []
        out = []
        for d in sorted(self.reports_dir.iterdir()):
            if not d.is_dir() or not is_valid_id(d.name):
                continue
            doc = self._read_json(d / "analysis.json")
            if doc:
                out.append({
                    "analysis_id": doc.get("analysis_id"),
                    "created_at": doc.get("created_at"),
                    "findings_count": len(doc.get("findings", [])),
                    "paths_count": len(doc.get("paths", [])),
                    "summary": doc.get("summary"),
                })
        return out

    # ------------------------------------------------------------- report --
    def save_report(self, analysis_id: str, kind: str, content: str) -> None:
        if kind not in ("report.json", "report.html"):
            raise ValueError("unknown report kind")
        path = _contained(self._reports_dir(analysis_id), self._reports_dir(analysis_id) / kind)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(content, encoding="utf-8")
        tmp.replace(path)

    def report_path(self, analysis_id: str, kind: str) -> Path:
        if kind not in ("report.json", "report.html"):
            raise ValueError("unknown report kind")
        return _contained(self._reports_dir(analysis_id), self._reports_dir(analysis_id) / kind)
