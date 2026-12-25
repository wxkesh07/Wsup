# Skill: Independent review

- **Trigger:** before any security-strength claim, release, or protocol change.
- **Inputs:** PROTOCOL.md, THREAT_MODEL.md, code, test evidence.
- **Procedure:** reviewer independence from the implementer; findings graded by severity with file/line evidence; each finding gets remediation + regression test; re-review verifies fixes; until a qualified cryptographer signs off, status stays "experimental, not independently reviewed" (PROTOCOL.md §11 gate unchecked).
- **Deliverables:** review findings/resolutions recorded in FINAL report + KNOWN_ISSUES.
- **Validation:** no open high-severity findings at release; claims match review scope exactly.
- **Failure conditions:** self-review presented as independent, suppressed warnings for a green report → claim downgraded.
