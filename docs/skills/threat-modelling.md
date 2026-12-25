# Skill: Threat modelling

- **Trigger:** new component, trust-boundary change, release claims.
- **Inputs:** `docs/THREAT_MODEL.md`, architecture in README.
- **Procedure:** list assets, boundaries (endpoint/relay/network/storage), attacker capabilities (malicious relay, MITM, malicious peer, stolen device, compromised deps); STRIDE per boundary; separate guaranteed vs explicitly-not-guaranteed (traffic analysis, endpoint compromise, availability); record residual risks as issues.
- **Deliverables:** updated THREAT_MODEL.md + KNOWN_ISSUES residual risks.
- **Validation:** every security claim in docs traces to a mechanism + test or is labelled intended/unproven.
- **Failure conditions:** anonymity/quantum-proof/production claims without evidence → downgrade the claim immediately.
