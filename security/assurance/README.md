# External security assurance engagement pack

**Status: preparation only. No independent assessor, penetration tester, SIEM owner or repository administrator has signed off these items.**

This directory turns release blockers into evidence-producing work packages. Assign accountable owners and independent verifiers; retain immutable evidence links, commit IDs, dates and retest outcomes. A plan, local test or project-authored assertion is not independent approval.

| Package | Required completion evidence |
|---|---|
| ML-KEM interoperability | Reproducible vectors and cross-provider results from an independent implementation |
| Cryptographic review | Signed independent report, finding register, remediation and retest |
| Penetration test | Signed rules of engagement, assessor report and retest |
| PCS architecture | Approved maintained protocol/library, threat analysis, interoperability tests and independent review |
| SIEM | Sanitized configuration, mTLS verification and SIEM-side receipt confirmation |
| GitHub governance | Administrator-recorded rulesets, settings and test evidence |

## Operating rules

1. Use isolated, non-production test environments until all gates are approved.
2. Never commit private keys, bearer credentials, raw customer data or sensitive test payloads.
3. Record exact repository commit, dependency versions, test tool versions and artifact digests.
4. Findings remain open until fixed and independently retested.
5. Missing evidence or unavailable controls are BLOCKED, not PASS.
6. Do not create a release tag solely to exercise or clear release gates.

## Current status

- Independent ML-KEM validation: NOT COMMISSIONED.
- Independent cryptographic review: NOT COMMISSIONED.
- Authorized penetration test: NOT COMMISSIONED.
- Production PCS ratchet: NOT APPROVED / NOT IMPLEMENTED.
- SIEM deployment: NOT DEPLOYED / RECEIPT NOT VERIFIED.
- GitHub admin controls: NOT VERIFIED.
- Release attestations: workflow exists; no authorized release evidence recorded.

These are status declarations, not a security certification.