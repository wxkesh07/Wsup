# Skill: Research

- **Trigger:** standards claims, algorithm selection, novelty questions.
- **Inputs:** primary sources (NIST CSRC/FIPS texts, RFCs, crate docs/changelogs); access dates.
- **Procedure:** verify exact revisions and errata status on primary pages (FIPS 203/204 final 2024-08-13; CSRC errata planning notes 2025–2026); separate standardised primitives from this project's unreviewed composition; mark inaccessible sources as such — never invent citations; record assumptions in DECISIONS.md.
- **Deliverables:** PROTOCOL.md §1/§11, DECISIONS.md entries with sources+dates.
- **Validation:** every standard claim cites document+date; design-review gate checklist stays honest (unchecked until reviewed).
- **Failure conditions:** citation from memory/secondary blog as authority for a security parameter → re-verify or remove claim.
