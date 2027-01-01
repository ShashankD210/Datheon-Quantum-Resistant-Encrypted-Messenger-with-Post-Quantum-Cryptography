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

## Machine-readable evidence register

Update [evidence-register.json](evidence-register.json) when evidence is produced. The CI validator in `scripts/validate_assurance_evidence.py` accepts only explicit lifecycle statuses and rejects a `PASS` entry unless it includes an accountable owner, independent verifier, completion date, exact reviewed commit SHA and at least one HTTPS evidence URL. A passing schema check validates record completeness only; it does not validate the truth or quality of the external evidence. Keep credentials and private keys out of the register.

## GitHub Actions transitive dependency lock

Direct action references are SHA-pinned and checked by CI, but that does not lock transitive action dependencies. The transitive lockfile gate is tracked separately as BLOCKED in the evidence register until an authorized maintainer generates and verifies the lockfile with the authenticated GitHub CLI extension. Do not hand-author or guess lockfile contents. After generation, review the dependency graph, commit the tool-produced lockfile, add the supported verification command to CI, and record the exact commit plus successful verification evidence.

## Engagement execution boundary

The repository change process does not provide procurement authority, an independent assessor, penetration-testing authorization, a production target, an external SIEM owner or repository-administrator authority. No third-party engagement or administrator-only control is represented as completed. Keep each gate open until the required independent, operational or administrator-produced evidence is linked in the register.
