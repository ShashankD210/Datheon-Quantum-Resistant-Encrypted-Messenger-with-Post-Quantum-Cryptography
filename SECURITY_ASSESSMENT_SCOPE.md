# Independent security assessment request package

## Engagement objective

Obtain an independent assessment of this educational/research repository before
any consideration of real-world deployment. The repository authors have not
performed or commissioned an independent cryptographic review or penetration
test. This document is a request/scope template, not evidence that an assessment
has occurred.

## Required assessor qualifications

- Demonstrated review experience with FIPS 203 ML-KEM and FIPS 204 ML-DSA.
- Experience auditing Rust cryptographic implementations, Python cryptographic
  API usage, protocol state machines, and network services.
- Ability to conduct authenticated and unauthenticated penetration testing,
  threat modeling, and dependency/supply-chain review.
- Independence from the implementation team; disclose conflicts of interest.

## In-scope assets

- `Week1/`: custom Rust ML-KEM-512/768/1024 implementation, arithmetic,
  NTT, encoding, sampling, implicit rejection, WASM bindings and ACVP tests.
- `week2/`: hybrid ratchet, key derivation, state handling and replay controls.
- `week3/`: WebSocket room relay, per-user credential room admission, explicit creator/invitee membership, per-IP/global
  connection caps, rate limiting, and client handshake.
- `week4/`: ML-KEM/X25519 hybrid handshake, ML-DSA identity authentication,
  AES-GCM channel, native OS keyring and encrypted-file identity persistence, peer pins, rotation, periodic symmetric key evolution, and UI.
- `.github/workflows/`, dependency manifests/lockfiles, SBOM and release process.

## Mandatory assessment activities

1. Independently verify ML-KEM against current NIST ACVP vectors and a second
   independently maintained implementation; inspect all parameter sets.
2. Review ML-DSA signing and verification, X25519 validation, HKDF context
   binding, nonce/counter behavior, key separation, transcript authentication,
   downgrade resistance and identity binding.
3. Analyze the protocol for active MITM, replay, unknown-key-share, downgrade,
   denial-of-service, per-user credential theft/replay, room invitation bypass, credential revocation, and relay
   impersonation threats.
4. Review native OS keyring backend selection and encrypted identity storage, scrypt parameters, passphrase handling,
   file permissions, legacy migration, backups, rotation and recovery.
5. Test Week 3 and Week 4 relays for connection exhaustion, per-IP spoofing
   behind proxies, malformed frames, slow clients, room exhaustion and cleanup.
6. Review periodic symmetric key evolution and the lack of a fresh-entropy post-compromise ratchet. Review Python/Rust dependencies, CI permissions, action pinning, SBOM
   completeness, provenance and artifact integrity.
7. Perform source review, static analysis, fuzzing, targeted dynamic testing,
   and a penetration test of a controlled deployment.

## Deliverables

- Written threat model and attack-surface inventory.
- Findings with severity, reproducible evidence, affected commit/file/line,
  impact, remediation, and retest status.
- Cryptographic correctness and side-channel analysis, including limitations.
- Dependency/SBOM and CI supply-chain review.
- Executive summary and explicit deployment recommendation.
- Retest report after fixes.

## Evidence available in this repository

- `SECURITY_ARCHITECTURE.md`, `SYSTEM_HARDENING.md`,
  `Week1/tests/ACVP-PROVENANCE.md`, and `week4/KEY_MANAGEMENT.md`.
- CI workflows, dependency audit jobs, regression tests, and generated
  CycloneDX SBOM artifact.
- The ACVP vector suite currently asserts 240 cases from a pinned NIST
  ACVP-Server commit. This is test evidence, not a certification or independent
  review. No cross-implementation ML-KEM validation has been completed.

## Out of scope / constraints

No production deployment is authorized by this repository change. Week 3 per-user relay credentials are bearer secrets; non-loopback service
requires TLS (`wss://`). Authenticated admission does not make the relay
trustworthy. Week 4's 100-message symmetric HKDF key evolution is not a fresh-
entropy ratchet and does not provide post-compromise security. The current
protocol is not claimed to provide formal post-compromise security, metadata
privacy, or production-grade abuse resistance.

## Assessment status

`NOT COMMISSIONED / NOT PERFORMED`. Repository changes cannot substitute for
a qualified independent assessor. The project owner must select an assessor,
agree scope and rules of engagement, authorize test infrastructure, and fund
the engagement.


## Added controls and remaining external engagement

The repository now has an expiring Week 3 credential registry, SIGHUP reload and
active-session revocation; Week 4 is explicitly loopback-only; CI includes bounded
connection-exhaustion testing and native keyring smoke tests; tagged releases
generate artifact provenance attestations; and ops/systemd routes JSON audit
records to journald for TLS-protected SIEM forwarding.

These project-authored controls are evidence for an assessor to test, not an
independent assessment. The owner must still commission cross-implementation
ML-KEM validation, independent cryptographic review and an authorized external
penetration test. No assessor has been engaged or report issued.


## Explicit post-compromise security boundary

Week 2's prototype is not an independently reviewed production ratchet and
must not be represented as closing the Week 4 PCS gap. Its current setup
requires an externally supplied shared secret and authenticated peer public
keys, while the module itself does not implement identity authentication. Its
review further warns that an attacker able to send or alter messages may
impersonate a participant and remain in the session. Assessors must evaluate
these limits against the intended threat model and independently review any
replacement protocol/library integration.
