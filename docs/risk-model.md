# Risk Model

The risk model turns rule findings into a deterministic priority for
triage. It is deliberately simple and fully reproducible: **identical
inputs yield identical severities, confidences, exploitability grades,
and priority scores, in the same order, on every run.**

## Three independent axes

The model never collapses these into one another:

| Axis | Meaning | Question it answers |
|---|---|---|
| **Severity** | Intrinsic impact *if the finding's prerequisites hold* | "How bad is it if this is real?" |
| **Confidence** | Evidence strength for the observed facts | "How sure are we the data means what the rule claims?" |
| **Exploitability** | Practical reachability judged from graph position only | "How close is this to a usable path?" |

Keeping the axes separate prevents the classic failure where a weakly
evidenced but scary-sounding finding outranks a confirmed hygiene gap.

## Severity

Severity describes impact under the assumption that the prerequisites
listed on the finding hold. Every grade has a rationale:

| Grade | Rationale |
|---|---|
| `critical` | Direct path to tier-0 control: domain replication rights (DCSync), full control over a privileged principal, or 1-hop membership in a privileged group. |
| `high` | Control that needs one extra step (rewrite DACL then act), nested reach of tier-0 groups, unconstrained delegation, or Kerberos exposure on privileged accounts. |
| `medium` | Real exposure with meaningful friction or smaller blast radius: large privileged-group membership, protocol-transition delegation, Kerberoastable non-privileged accounts, attack paths of 4+ hops. |
| `low` | Reserved for findings with minor impact (currently unused by rules). |
| `info` | Observed configuration worth knowing but dormant (e.g. SPN on a disabled account). |

## Confidence

| Grade | Rationale |
|---|---|
| `confirmed` | The finding's facts are fully within the dataset (membership edges, ACL grants, SPN presence, group sizes). |
| `probable` | The facts are real but the claim composes them into an interpretation (multi-edge attack paths, delegation abuse potential). |
| `speculative` | Pattern matched with context that may invalidate it (currently unused; reserved). |

## Exploitability

Judged **only from graph position**, never from unmodeled attacker
capability:

| Grade | Rationale |
|---|---|
| `direct` | The observed edges alone suffice; no further steps beyond exercising the right. |
| `reachable` | A short, concrete chain (2-3 hops) or an exposure any authenticated principal can reach. |
| `chained` | One step among several in a longer chain. |
| `unknown` | Cannot be judged from the rule's data (e.g. whether a group member is compromisable). |

## Priority

Priority is an *ordering aid for triage*, **not** a probability of
compromise. It is a fixed weighted sum:

```
priority = severity_weight + exploitability_weight + confidence_weight
```

| Severity | | Exploitability | | Confidence | |
|---|---|---|---|---|---|
| critical | 40 | direct | 15 | confirmed | 10 |
| high | 30 | reachable | 10 | probable | 6 |
| medium | 20 | chained | 6 | speculative | 2 |
| low | 10 | unknown | 0 | | |
| info | 0 | | | | |

Maximum is 65 (40 + 15 + 10). Severity dominates the sum, then
exploitability, then confidence — a critical/unconfirmed finding can
never outrank a critical/confirmed one at equal exploitability, and
severity ordering is preserved within any fixed pair of the other axes.

Findings are reported sorted by priority (descending), then `rule_id`,
then `finding_id` — the tie-breakers make the output byte-stable.

## Facts vs. assumptions

Every finding carries three separate lists:

- **observed** — facts directly present in the dataset, each backed by
  at least one evidence reference pointing at the real input record
  (source file, format, record index, original identifier).
- **assumptions** — interpretations that may not hold in the live
  environment (e.g. "the ACL grant reflects the live security
  descriptor").
- **prerequisites** — conditions that must hold before the impact can
  materialize (e.g. "the password must be weak enough to crack").

Rules never upgrade an assumption into an observation. In particular:
an SPN alone does not prove a vulnerability (crackability is a
prerequisite), and an ACL grant is reported as a configuration fact,
not as demonstrated exploitation.
