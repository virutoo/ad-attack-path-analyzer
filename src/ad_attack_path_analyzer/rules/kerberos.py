"""RULE ADAPA-005: Kerberos exposure indicators from SPN and account data.

The synthetic format models service accounts via ``spn`` and account
state via ``enabled``/``admin_count``. An SPN makes an account's
long-term key a Kerberos service ticket target, which exposes it to
Kerberoasting — but only if the key is weak enough to crack. That is a
prerequisite, not an observed fact, so the rule's wording stays at
"indicator".
"""

from __future__ import annotations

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

RULE_ID = "ADAPA-005"

_DESCRIPTION = (
    "The account has one or more service principal names (SPNs), so its "
    "long-term key can be requested as a Kerberos service ticket by any "
    "authenticated principal. An SPN is an exposure indicator, not proof "
    "of a vulnerability: exploitation additionally requires that the "
    "account's password can be cracked offline, which the dataset cannot "
    "show. Accounts flagged as admin_count carry privileged credentials, "
    "which raises the impact if the credential falls."
)


class KerberosExposureRule(Rule):
    """SPN-bearing accounts, graded by admin_count and account state.

    Severity: high for admin_count accounts with SPNs, medium otherwise;
    disabled accounts yield info (exposure exists but is dormant).
    Confidence: confirmed for the indicator itself (SPN is a dataset
    fact); the crackability step is left to prerequisites.
    Exploitability: reachable — any authenticated principal can request
    the service ticket; what they get out of it is not modeled.
    """

    rule_id = RULE_ID
    title = "Service account exposed to offline credential attacks (Kerberoasting)"
    description = _DESCRIPTION

    def analyze(self, ctx: RuleContext) -> list[Finding]:
        findings: list[Finding] = []
        for user in ctx.engine.dataset.users:
            if not user.spn:
                continue
            if not user.enabled:
                sev = Severity.INFO
                state = "account is disabled"
            elif user.admin_count:
                sev = Severity.HIGH
                state = "account is flagged admin_count"
            else:
                sev = Severity.MEDIUM
                state = "account is enabled"
            prov = user.provenance
            findings.append(Finding(
                finding_id=finding_id(RULE_ID, [user.id]),
                rule_id=RULE_ID,
                title=self.title,
                description=self.description,
                severity=sev,
                confidence=Confidence.CONFIRMED,
                exploitability=Exploitability.REACHABLE,
                affected_objects=[AffectedObject(object_id=user.id, name=user.name,
                                                 kind=user.kind.value)],
                evidence=[EvidenceRef(
                    source_name=prov.source_name,
                    source_format=prov.source_format.value,
                    record_index=prov.record_index,
                    original_id=prov.original_id,
                    object_id=user.id,
                )],
                observed=[
                    (f"{user.name} has {len(user.spn)} SPN(s) "
                    f"({', '.join(user.spn[:3])}); {state}"),
                ],
                assumptions=[
                    ("The SPN list reflects the live account's servicePrincipalName "
                    "attribute."),
                ],
                prerequisites=[
                    "The requesting principal must be authenticated to the domain.",
                    ("The account's password must be weak enough to crack offline; "
                    "crackability is not observable in the dataset."),
                ],
                impact=(
                    "Any authenticated principal can request a service ticket for "
                    "the SPN and attack the enclosed credential material offline. "
                    "Success yields the account's plaintext password."
                ),
                remediation=(
                    "Use long random passwords or group managed service accounts; "
                    "avoid privileged (admin_count) accounts as SPN holders; "
                    "monitor service-ticket requests against dormant accounts."
                ),
            ))
        return findings
