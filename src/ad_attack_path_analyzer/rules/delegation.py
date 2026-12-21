"""RULE ADAPA-004: delegation configuration review (when required fields exist).

The synthetic format currently models delegation as optional boolean flags
on users/computers (``trusted_to_authenticate`` = TRUSTED_TO_AUTH_FOR_
DELEGATION, ``unconstrained_delegation`` = "account is trusted for
delegation"). Records missing these fields are **skipped silently** by this
rule: absence of a field is not evidence of a safe or unsafe setting.
"""

from __future__ import annotations

from pydantic import BaseModel

from ad_attack_path_analyzer.ingest.models import ComputerObject, UserObject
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
from ad_attack_path_analyzer.rules.helpers import finding_id

RULE_ID = "ADAPA-004"


class DelegationFlags(BaseModel):
    """Delegation-related flags extracted from a record, or None if absent."""

    unconstrained: bool
    protocol_transition: bool  # TRUSTED_TO_AUTH_FOR_DELEGATION


def _flags(record: UserObject | ComputerObject) -> DelegationFlags | None:
    """Read delegation flags; None when the dataset does not carry them.

    The ingest schema stores these as optional extra flags. Access is
    defensive because the synthetic schema may legitimately not include
    delegation at all — in that case the rule has nothing to say.
    """
    u = getattr(record, "unconstrained_delegation", None)
    t = getattr(record, "trusted_to_authenticate", None)
    if u is None and t is None:
        return None
    return DelegationFlags(unconstrained=bool(u), protocol_transition=bool(t))


class DelegationReviewRule(Rule):
    """Flags accounts with risky delegation configuration.

    Severity: high for unconstrained delegation (credential exposure on any
    authenticated connection), medium for protocol transition (constrained
    delegation without conformance — narrower but still misuse-prone).
    Confidence: probable — flags describe configuration, and abuse requires
    a foothold on the account or its host. Exploitability: unknown from
    graph position alone.
    """

    rule_id = RULE_ID
    title = "Account configured for risky delegation"
    description = (
        "The account carries delegation flags that can expose credentials or "
        "allow impersonation when prerequisites are met. Delegation settings "
        "are configuration facts; whether they are exploitable depends on "
        "factors not present in the dataset."
    )

    def analyze(self, ctx: RuleContext) -> list[Finding]:
        findings: list[Finding] = []
        for record in (*ctx.engine.dataset.users, *ctx.engine.dataset.computers):
            flags = _flags(record)
            if flags is None:
                continue  # field absent — rule says nothing (no inference)
            if flags.unconstrained:
                sev, observed = Severity.HIGH, "trusted for unconstrained delegation"
            elif flags.protocol_transition:
                sev, observed = Severity.MEDIUM, ("trusted to authenticate for delegation " \
                                                 "(protocol transition)")
            else:
                continue
            prov = record.provenance
            findings.append(Finding(
                finding_id=finding_id(RULE_ID, [record.id, observed]),
                rule_id=RULE_ID,
                title=self.title,
                description=self.description,
                severity=sev,
                confidence=Confidence.PROBABLE,
                exploitability=Exploitability.UNKNOWN,
                affected_objects=[AffectedObject(object_id=record.id, name=record.name,
                                                 kind=record.kind.value)],
                evidence=[EvidenceRef(
                    source_name=prov.source_name,
                    source_format=prov.source_format.value,
                    record_index=prov.record_index,
                    original_id=prov.original_id,
                    object_id=record.id,
                )],
                observed=[f"{record.name}: {observed}"],
                assumptions=[
                    "The flags reflect the live directory configuration.",
                ],
                prerequisites=(
                    [("Control of the account or an authenticated session on its host "
                     "is required before delegation can be abused.")]
                ),
                impact=(
                    "Unconstrained delegation exposes the account's TGT to any "
                    "service it authenticates to; protocol transition allows "
                    "S4U impersonation within the delegation scope. Either can "
                    "yield credential material for other principals."
                ) if flags.unconstrained else (
                    "Protocol transition permits the account to obtain service "
                    "tickets for other users toward its services, which can be "
                    "abused for impersonation if the account is compromised."
                ),
                remediation=(
                    "Disable delegation unless strictly required; prefer "
                    "resource-based constrained delegation with an explicit "
                    "allowlist, and protect delegation-capable accounts like "
                    "tier-0 assets."
                ),
            ))
        return findings
