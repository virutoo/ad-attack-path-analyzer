# Security Limitations

Read this before trusting any output from this tool.

## What this tool does NOT do

- **No live domain access.** No LDAP, SMB, Kerberos, DNS, or any network
  connection to a directory service. Ever. All analysis happens on files you
  provide.
- **No exploitation.** No credential attacks, no Kerberoasting, no relaying,
  no remote execution. The tool reasons about *potential* paths in graph
  data; it never attempts them.
- **No scanning.** Nothing here sends packets beyond serving its own local
  web UI to you.

## Trust boundaries

- **Uploaded datasets are untrusted input.** JSON files are parsed and
  size-limited; never run the analyzer on data from an untrusted source
  without reviewing it. Malformed files are rejected, not executed.
- **Findings are heuristic.** A reported path is a *hypothesis* about
  privilege escalation derived from graph structure, not proof of
  exploitability. Every finding needs human validation before remediation
  planning.
- **Coverage gaps.** BloodHound exports and synthetic datasets vary in
  schema and completeness. Absence of a finding is not evidence of safety —
  missing edges produce missed paths, not honest negatives.
- **Stale data.** Analysis is only as current as the export. Directory state
  changes constantly; re-collect before acting on results.

## Reporting

Generated reports contain names and identifiers from your directory. Treat
them as confidential and never commit them (the repo ignores `reports/`).
