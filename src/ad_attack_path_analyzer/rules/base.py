"""Finding model and rule interface.

Every finding separates *observed facts* (with evidence references into the
imported dataset) from *assumptions* and *prerequisites* (what would need
to be true for the risk to materialize). Severity, confidence, and
exploitability are modeled as independent axes — see docs/risk-model.md.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    """Intrinsic impact if the finding's prerequisites hold (see risk model)."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(StrEnum):
    """How sure we are that the observed facts mean what the rule claims."""

    CONFIRMED = "confirmed"      # facts fully within the dataset support it
    PROBABLE = "probable"        # facts support it; some interpretation
    SPECULATIVE = "speculative"  # pattern matched; context may invalidate


class Exploitability(StrEnum):
    """Practical reachability, judged from graph position only."""

    DIRECT = "direct"          # no further steps needed beyond the observed edges
    REACHABLE = "reachable"    # connected to a high-value target via modeled edges
    CHAINED = "chained"        # one of several steps in a longer path
    UNKNOWN = "unknown"        # cannot be judged from available data


class EvidenceRef(BaseModel):
    """A pointer back to an input record backing an observed fact."""

    source_name: str = Field(min_length=1)
    source_format: str = Field(min_length=1)
    record_index: int = Field(ge=0)
    original_id: str = Field(min_length=1)
    object_id: str | None = None
    relationship: str | None = None  # "<src> <rel_type> <tgt>" original edge string


class AffectedObject(BaseModel):
    object_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    kind: str = Field(min_length=1)


class Finding(BaseModel):
    """A structured, reproducible finding produced by one rule."""

    finding_id: str = Field(min_length=1, description="Stable per-instance id")
    rule_id: str = Field(min_length=1)
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    exploitability: Exploitability
    affected_objects: list[AffectedObject] = Field(min_length=1)
    evidence: list[EvidenceRef] = Field(min_length=1)
    observed: list[str] = Field(
        min_length=1,
        description="Facts directly observed in the dataset",
    )
    assumptions: list[str] = Field(
        default_factory=list,
        description="Interpretations that may not hold in the real environment",
    )
    prerequisites: list[str] = Field(
        default_factory=list,
        description="Conditions that must hold for impact to materialize",
    )
    impact: str
    remediation: str


class RuleContext:
    """Everything a rule may read: the graph engine and analysis config."""

    def __init__(self, engine, config) -> None:
        self.engine = engine
        self.config = config


class Rule(ABC):
    """A deterministic analysis rule over a validated dataset's graph.

    Rules must be pure: same dataset + config ⇒ same findings, in the same
    order. They must not mutate the dataset or graph.
    """

    rule_id: str
    title: str
    description: str

    @abstractmethod
    def analyze(self, ctx: RuleContext) -> list[Finding]:
        """Return findings for the dataset in ``ctx``. May return []."""
