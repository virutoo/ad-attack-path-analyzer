"""CLI: validate and summarize dataset files without importing into a graph.

Usage::

    python -m ad_attack_path_analyzer.dataset_cli FILE [FILE ...]

Exit codes: 0 = valid, 1 = validation errors, 2 = usage/IO error.
"""

from __future__ import annotations

import json
import sys

from ad_attack_path_analyzer.ingest.errors import IngestIssue
from ad_attack_path_analyzer.ingest.files import FileReadError, read_dataset_file
from ad_attack_path_analyzer.ingest.importer import import_files


def _issue_to_dict(iss: IngestIssue) -> dict:
    return iss.model_dump()


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("usage: python -m ad_attack_path_analyzer.dataset_cli FILE [FILE ...]",
              file=sys.stderr)
        return 2

    try:
        files = [(name, read_dataset_file(name)) for name in argv]
    except FileReadError as exc:
        print(json.dumps({"valid": False, "errors": [_issue_to_dict(exc.issue)]}, indent=2))
        return 1

    result = import_files(files)
    report = {
        "valid": result.valid,
        "summary": result.summary.__dict__ if result.summary else None,
        "errors": [_issue_to_dict(e) for e in result.errors],
        "warnings": [_issue_to_dict(w) for w in result.warnings],
    }
    print(json.dumps(report, indent=2))
    return 0 if result.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
