"""Deterministic risk model: priority from severity x confidence x exploitability.

Documented in docs/risk-model.md. The mapping below is the single source
of truth: identical findings always produce identical priorities.

Priority is an *ordering aid for triage*, not a probability of compromise.
Severity (impact if prerequisites hold), confidence (evidence strength),
and exploitability (graph reachability) are reported separately and never
collapsed into one another.
"""

from __future__ import annotations

from ad_attack_path_analyzer.rules.base import Confidence, Exploitability, Finding, Severity

# Axis weights chosen so that severity dominates, then exploitability, then
# confidence. Rationale in docs/risk-model.md#priority.
_SEVERITY_WEIGHT = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 30,
    Severity.MEDIUM: 20,
    Severity.LOW: 10,
    Severity.INFO: 0,
}

_EXPLOITABILITY_WEIGHT = {
    Exploitability.DIRECT: 15,
    Exploitability.REACHABLE: 10,
    Exploitability.CHAINED: 6,
    Exploitability.UNKNOWN: 0,
}

_CONFIDENCE_WEIGHT = {
    Confidence.CONFIRMED: 10,
    Confidence.PROBABLE: 6,
    Confidence.SPECULATIVE: 2,
}

_MAX_PRIORITY = 65  # 40 + 15 + 10


def priority_of(finding: Finding) -> int:
    """Deterministic 0-65 priority score for one finding."""
    return (
        _SEVERITY_WEIGHT[finding.severity]
        + _EXPLOITABILITY_WEIGHT[finding.exploitability]
        + _CONFIDENCE_WEIGHT[finding.confidence]
    )


def sort_key(finding: Finding) -> tuple[int, str, str]:
    """Sort findings by priority desc, then rule_id, then finding_id.

    The tie-breakers keep output byte-stable across runs regardless of
    dict/set iteration order.
    """
    return (-priority_of(finding), finding.rule_id, finding.finding_id)
