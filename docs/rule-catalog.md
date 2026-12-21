# Rule Catalog

Deterministic rules over the validated dataset's graph. Rules are pure:
same dataset + same `AnalysisConfig` ⇒ same findings in the same order.
Configuration (privileged-group patterns, thresholds, hop limits, rule
toggles) lives in `AnalysisConfig` (see `rules/config.py`); privileged
groups are selected by case-insensitive glob patterns against group
names.

Every finding contains: stable `finding_id` (`<rule-id>:<8 hex of
sha256>` over the finding's identity parts) and `rule_id`, title,
description, severity, confidence, exploitability, affected objects,
evidence references into the input records, observed facts, assumptions,
prerequisites, impact explanation, and remediation. Severity /
confidence / exploitability semantics: [risk-model.md](risk-model.md).

## ADAPA-001 — Nested membership reaching privileged groups

- **What:** shortest path of `member_of` edges from any user, group, or
  computer to a configured privileged group, possibly through
  intermediate groups (nesting).
- **Grading:** critical with direct exploitability at 1 hop; high with
  chained exploitability beyond. Confidence: confirmed (membership is a
  dataset fact).
- **Caveats:** membership is a modeled fact of the export; usable
  privilege additionally requires an authenticatable principal.
- **Remediation:** flatten nested chains, enforce tiered administration.

## ADAPA-002 — Risky modeled ACL relationships on sensitive objects

- **What:** `generic_all`, `write_dacl`, `owners`, or `dcsync` edges
  whose target is a domain, privileged group, or user.
- **Grading:** dcsync on a domain and generic_all on a privileged target
  are critical/direct; generic_all elsewhere high/direct;
  write_dacl and owners high (privileged target) or medium, both
  chained (control requires rewriting the DACL first). Confidence:
  confirmed for the grant itself.
- **Caveats:** an ACL grant is a configuration fact. It is flagged for
  what the right enables in principle — this is *not* evidence that
  exploitation happened or that every ACL is dangerous. Deny ACEs,
  blocking SIDs, and sandboxing are not modeled.
- **Remediation:** verify intent, remove or constrain, audit ACL
  changes on sensitive objects.

## ADAPA-003 — Excessive or unexpected privileged-group membership

- **What:** a configured privileged group whose direct membership
  exceeds `max_group_members_flagged` (default 25), or that contains
  computer accounts.
- **Grading:** medium for oversized membership, high for computer
  members. Confidence: confirmed (counts are facts). Exploitability:
  unknown — whether any member is compromisable is outside this rule's
  scope.
- **Caveats:** a hygiene signal, not a compromise path; the threshold
  is a configured assumption about intended group size.
- **Remediation:** reduce permanent membership; JIT/time-bound
  elevation; audit computer members.

## ADAPA-004 — Delegation configuration review

- **What:** users/computers carrying `unconstrained_delegation` or
  `trusted_to_authenticate` (protocol transition) flags.
- **Grading:** high for unconstrained delegation, medium for protocol
  transition. Confidence: probable. Exploitability: unknown.
- **Caveats:** records missing these fields are skipped — absence of a
  field is not evidence of a safe setting, and no inference is made
  from it. Flags describe configuration; abuse requires a foothold.
- **Remediation:** disable unneeded delegation; prefer resource-based
  constrained delegation with explicit allowlists.

## ADAPA-005 — Kerberos exposure indicators (SPN / account data)

- **What:** user accounts with SPNs, graded by account state.
- **Grading:** high if `admin_count`, medium if enabled, info if
  disabled. Confidence: confirmed for the indicator. Exploitability:
  reachable (any authenticated principal can request the service
  ticket).
- **Caveats:** an SPN is an exposure *indicator*, not proof of a
  vulnerability: exploitation additionally requires the account
  password to be weak enough to crack offline, which the dataset cannot
  show. That condition is stated as a prerequisite, never asserted.
- **Remediation:** long random passwords or gMSA; keep privileged
  accounts SPN-free.

## ADAPA-006 — Potential attack paths from the graph engine

- **What:** shortest paths (BFS, all modeled relationship types) from
  any principal to a configured privileged group, within `max_hops`.
  Unlike ADAPA-001 this composes *all* edge types (membership, ACL
  grants, delegation-independent edges).
- **Grading:** critical/direct at 1 hop; high/reachable at 2-3 hops;
  medium/chained beyond. Confidence: probable — edges are facts, the
  composed chain is an interpretation.
- **Caveats:** a path is a chain of modeled facts; each step is only as
  good as its ingest mapping, and the finding does not assert the
  sequence was or can be executed in the live domain.
- **Remediation:** verify each edge on the shortest path is real and
  intended; break the chain at its weakest link.

## API usage

```bash
curl -F "files=@data/examples/risky-domain.synthetic.json" \
     http://127.0.0.1:8000/api/analyses
```

Creation returns an analysis ID, timestamp, counts and warnings. Fetch
`GET /api/analyses/{analysis_id}` for the summary and ranked findings.
See the [API reference](api.md) for validation errors. An optional
`config_json` form field accepts an `AnalysisConfig` JSON document
(e.g. to override privileged-group patterns or disable rules).

## Limitations

- Only relationship types in the ingest vocabulary are modeled;
  unmodeled vectors (GPP passwords, certificate abuse, LAPS, relay) are
  out of scope.
- Data is a snapshot: findings describe the export, not the live
  domain.
- Severity weights are a static, documented heuristic — not a
  probability, and not context-adaptive.
