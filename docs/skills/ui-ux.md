# Skill: UI/UX

- **Trigger:** CLI prompts, status display, embedded web UI.
- **Inputs:** PROTOCOL.md §8 trust states; `ui.html` + CLI status output.
- **Procedure:** dark-first, responsive; three visually distinct indicators — transport connected / encrypted session established / identity verified — never conflated; first-contact impersonation warning; fingerprint shown grouped for read-back; keyboard-operable controls, visible focus, labelled inputs, `aria-live` for messages; meaningful errors, no fake security dashboards.
- **Deliverables:** UI.html + CLI rendering of the same three states.
- **Validation:** demo run (trust shows unverified before OOB compare, verified after); manual keyboard/contrast check.
- **Failure conditions:** verified badge for unverified peer, hidden security state → blocker.
