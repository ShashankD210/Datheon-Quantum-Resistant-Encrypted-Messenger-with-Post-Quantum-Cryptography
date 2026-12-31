# Independent security release-gate evidence

**Status: BLOCKED — no independent assessor evidence is currently recorded.**

This document is an acceptance checklist and evidence register. It is not a test
report, certificate, attestation, or claim that any external assessment has
occurred. Repository CI, NIST ACVP regression vectors, and project-authored
self-tests cannot satisfy the independent gates below.

## Gate 1 — Independent ML-KEM cross-implementation validation

**Current status:** NOT PERFORMED.

Required evidence:

- [ ] Assessor organization, named reviewer and independence/conflict declaration.
- [ ] Separately maintained implementation name, version, source commit and build provenance.
- [ ] Exact FIPS 203 parameter sets tested: ML-KEM-512, ML-KEM-768 and ML-KEM-1024.
- [ ] Reproducible clean-build instructions, toolchain versions and environment.
- [ ] Deterministic key-generation, encapsulation and decapsulation comparisons, with
      test-case identifiers and output digests.
- [ ] Invalid-key, malformed-ciphertext and implicit-rejection behavior results.
- [ ] Fuzzing, edge-case, memory-safety and side-channel assessment results.
- [ ] Signed report, findings, remediation references and independent retest results.

Acceptance: all applicable test cases pass; cross-implementation behavior is
explained and consistent; no unresolved critical/high correctness or memory-safety
finding remains; the signed report states limitations and exact tested commits.

## Gate 2 — Independent cryptographic and protocol review

**Current status:** NOT COMMISSIONED.

Required evidence:

- [ ] Qualified cryptographer/review team and independence declaration.
- [ ] Exact repository commit and protocol version in scope.
- [ ] Threat model and data-flow review covering handshake, transcript binding,
      downgrade resistance, identity authentication, replay, nonce/counter safety,
      key separation, KDF context, state transitions and error handling.
- [ ] Review of ML-KEM/ML-DSA API use, X25519 input handling, AES-GCM nonce
      uniqueness, key lifecycle, side channels and secret-memory handling.
- [ ] Explicit analysis of the Week 4 100-message symmetric HKDF evolution and
      lack of fresh-entropy post-compromise recovery.
- [ ] Signed report, severity-rated findings, remediation owners and retest evidence.

Acceptance: no unresolved critical/high cryptographic or protocol findings;
residual risks and security claims are documented; an independent reviewer
approves the exact candidate commit in writing.

## Gate 3 — Authorized external penetration test

**Current status:** NOT COMMISSIONED.

Required evidence:

- [ ] Written authorization, rules of engagement, scope, dates and emergency contacts.
- [ ] Isolated test deployment and explicit asset/IP/domain allowlist.
- [ ] Agreed test accounts, test data, rate limits and denial-of-service constraints.
- [ ] Tests covering authentication/authorization, tenant and room isolation,
      credential expiry/revocation, WebSocket abuse, resource exhaustion,
      malformed input, relay trust assumptions, key storage and recovery.
- [ ] Report with reproducible findings, severity, impact and remediation.
- [ ] Retest report showing closure or formally accepted residual risks.

Acceptance: no unresolved critical/high exploitable finding; all fixes are retested;
the deployment owner signs off on documented residual risks.

## Release decision

A release candidate must identify one immutable commit SHA. Each gate must be
marked **PASS** only after the corresponding independent report and retest
evidence have been reviewed and retained. Otherwise mark it **BLOCKED** or
**NOT APPLICABLE** with an explicit rationale and approver. Never convert
"planned", "CI passed", "not tested", or "no finding reported" into "PASS".

| Gate | Current state | Evidence location / report ID | Reviewer / approval |
|---|---|---|---|
| ML-KEM cross-implementation validation | BLOCKED | Not supplied | Not assigned |
| Independent cryptographic/protocol review | BLOCKED | Not supplied | Not assigned |
| Authorized external penetration test | BLOCKED | Not supplied | Not assigned |

## Evidence handling

Store confidential reports in an access-controlled location, not in public
repository issues or commits. Keep only non-sensitive report identifiers,
assessment dates, assessed commit SHA, summary disposition and remediation
tracking references in this register. Retain signed reports, test artifacts,
tool versions, logs and retest records according to the organization's
security evidence-retention policy.

The project owner must commission qualified independent assessors, authorize
the scope and infrastructure, fund the work, remediate findings and obtain
retests. A repository maintainer cannot self-certify these independent gates.
