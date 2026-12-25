# Skill: DevSecOps

- **Trigger:** CI, release prep, secret handling in tooling.
- **Inputs:** `.github/workflows/ci.yml`, scripts/*.ps1, AGENTS.md hard rules.
- **Procedure:** CI runs fmt/clippy(-D warnings)/test/release-build on Windows+Linux; least-privilege workflow permissions; secrets only via env in local runs (never args/source); demo scripts use throwaway local passphrases and temp stores; no auto-commit/push/deploy from agents without approval; document release integrity limits (no signing key ceremony in MVP).
- **Deliverables:** CI workflow, scripts, this playbook set.
- **Validation:** CI definition reviewed; local `scripts/test.ps1` mirrors CI steps.
- **Failure conditions:** secrets in repo/logs, privileged CI tokens, unreviewed auto-release → block.
