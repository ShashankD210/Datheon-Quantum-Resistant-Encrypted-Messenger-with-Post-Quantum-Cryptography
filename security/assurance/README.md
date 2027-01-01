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


## Post-PR #36 status refresh — 2027-01-01

PR [#36](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/36)
is merged into `main` at `0e4f6c94a6919eebc3b5a38721c82f7c327de9a7`. Its PR CI run
[53085412285](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53085412285)
passed all nine jobs. The merge-triggered main CI run
[53086161017](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086161017)
and CodeQL run
[53086160678](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086160678)
were still running at this refresh, with Rust the remaining active job in each.
These results must be rechecked before declaring the merge commit fully green.

The assurance register remains intentionally conservative. The authenticated
transitive Actions lockfile, administrator-applied branch and tag protections,
independent ML-KEM interoperability validation, independent cryptographic review,
authorized penetration test, production PCS ratchet, SIEM receipt and release
attestation verification are not completed by a successful CI run or documentation
change. Keep these gates open until their specified evidence is available.


## Latest CI evidence refresh — PR #37 — 2027-01-01

The merge-triggered CodeQL run
[53086160678](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086160678)
has completed successfully for the PR #36 merge commit, with Rust, Python,
JavaScript/TypeScript and Actions analyses passing. Main CI run
[53086161017](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086161017)
still had the Rust job in progress; its other eight jobs passed. PR #37 CI
[53086378938](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086378938)
and PR #37 CodeQL
[53086376299](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086376299)
were in progress at this poll. These statuses are snapshots, not final
conclusions; recheck before merge. External and administrator-only gates above
remain open and require their specified evidence.


## Corrected main CI and current PR #37 status — 2027-01-01

The previous section's main-branch CI snapshot is superseded. Main CI run
[53086161017](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086161017) completed
successfully for merge commit `0e4f6c94a6919eebc3b5a38721c82f7c327de9a7`,
with all nine jobs passing. Main CodeQL run
[53086160678](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086160678) also
completed successfully for that commit across Rust, Python, JavaScript/TypeScript
and Actions.

PR #37 latest-head CI run
[53086460133](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086460133) and CodeQL
run [53086459365](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086459365) were
still in progress at this check. Native-keyring jobs had passed; browser,
Python and Rust CI jobs remained active. Python and Actions CodeQL analyses had
passed; Rust and JavaScript/TypeScript analyses remained active. Do not treat
these partial results as a completed PR validation.

GitHub reports PR #37 as mergeable, and the branch comparison is four commits
ahead and zero behind `main`; no file conflict is reported. The open external
and administrator-only gates in the Current status section remain unchanged.
