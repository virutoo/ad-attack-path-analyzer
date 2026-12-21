"""Rules engine: deterministic rules over the imported dataset's graph.

Catalog: ADAPA-001 nested membership, ADAPA-002 risky ACL grants,
ADAPA-003 privileged-group membership hygiene, ADAPA-004 delegation
review, ADAPA-005 Kerberos exposure indicators, ADAPA-006 modeled attack
paths. See docs/risk-model.md and docs/rule-catalog.md.
"""

from __future__ import annotations

from ad_attack_path_analyzer.rules.attack_paths import AttackPathRule
from ad_attack_path_analyzer.rules.base import (
    AffectedObject,
    Confidence,
    EvidenceRef,
    Exploitability,
    Finding,
    Rule,
    RuleContext,
    Severity,
)
from ad_attack_path_analyzer.rules.config import AnalysisConfig
from ad_attack_path_analyzer.rules.delegation import DelegationReviewRule
from ad_attack_path_analyzer.rules.kerberos import KerberosExposureRule
from ad_attack_path_analyzer.rules.nested_membership import NestedMembershipRule
from ad_attack_path_analyzer.rules.privileged_members import PrivilegedGroupMembersRule
from ad_attack_path_analyzer.rules.risk import priority_of, sort_key
from ad_attack_path_analyzer.rules.risky_aces import RiskyAclRule

# Instantiated once per analysis; rules are stateless and pure.
ALL_RULES: list[Rule] = [
    NestedMembershipRule(),
    RiskyAclRule(),
    PrivilegedGroupMembersRule(),
    DelegationReviewRule(),
    KerberosExposureRule(),
    AttackPathRule(),
]

__all__ = [
    "ALL_RULES",
    "AffectedObject",
    "AnalysisConfig",
    "AttackPathRule",
    "Confidence",
    "DelegationReviewRule",
    "EvidenceRef",
    "Exploitability",
    "Finding",
    "KerberosExposureRule",
    "NestedMembershipRule",
    "PrivilegedGroupMembersRule",
    "RiskyAclRule",
    "Rule",
    "RuleContext",
    "Severity",
    "priority_of",
    "sort_key",
]
