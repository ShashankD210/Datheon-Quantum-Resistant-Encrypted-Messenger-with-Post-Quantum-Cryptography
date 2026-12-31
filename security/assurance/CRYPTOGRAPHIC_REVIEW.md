# Independent cryptographic and protocol review work order

**Status: NOT COMMISSIONED.** This is a review scope, not a completed audit.

## Reviewer requirements

Select an independent reviewer with demonstrable experience in post-quantum cryptography, secure messaging protocols, Rust constant-time analysis, Python cryptographic API use and threat modeling. Require conflict-of-interest disclosure and a written scope.

## Required review areas

- Week 1 ML-KEM implementation: FIPS 203 conformance, arithmetic, NTT, sampling, encoding, implicit rejection, error handling, side channels and test provenance.
- Week 4 hybrid handshake: X25519 validation, ML-KEM lifecycle, ML-DSA identity authentication, transcript and identity binding, downgrade/unknown-key-share resistance, HKDF context separation and AEAD nonce uniqueness.
- Week 2 ratchet: externally supplied initial secret and peer-authentication assumptions, state transitions, skipped-key handling, replay, rollback, key deletion and active-attacker recovery.
- Week 4 session evolution: clarify that periodic symmetric HKDF evolution alone is not PCS.
- Relay and credentials: bearer-token lifecycle, authorization, room admission, revocation, rate limits, exhaustion and trust boundaries.
- Persistence: native keyring selection, encrypted identity file, password KDF, permissions, backup/restore and rollback.
- Build/release: dependencies, CI permissions, action pinning, SBOM, attestations and artifact verification.

## Required deliverables

1. Threat model and data-flow diagrams.
2. Findings with severity, affected commit and file/line, prerequisites, impact, reproducible steps and remediation.
3. Cryptographic correctness analysis and explicit limitations.
4. Side-channel and memory-erasure analysis appropriate to each language/runtime.
5. Protocol state-machine analysis for active and passive attackers.
6. Prioritized remediation and independent retest report.
7. Signed final report with deployment recommendation.

## Acceptance

No unresolved Critical or High finding; accepted residual risks have named owners and written approval; fixes are retested; claims match the reviewed commit. Review of a different commit does not approve the current release candidate.

## Engagement record

- Assessor / firm:
- Independence and conflict disclosure:
- Scope and rules of engagement:
- Reviewed commit:
- Report identifier and protected location:
- Critical / High / Medium / Low findings:
- Remediation PRs:
- Retest report:
- Signatory / date:
- Status: NOT COMMISSIONED