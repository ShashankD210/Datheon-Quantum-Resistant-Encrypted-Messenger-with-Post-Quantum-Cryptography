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
- `week3/`: WebSocket room relay, bearer-token room admission, per-IP/global
  connection caps, rate limiting, and client handshake.
- `week4/`: ML-KEM/X25519 hybrid handshake, ML-DSA identity authentication,
  AES-GCM channel, encrypted identity persistence, peer pins, rotation and UI.
- `.github/workflows/`, dependency manifests/lockfiles, SBOM and release process.

## Mandatory assessment activities

1. Independently verify ML-KEM against current NIST ACVP vectors and a second
   independently maintained implementation; inspect all parameter sets.
2. Review ML-DSA signing and verification, X25519 validation, HKDF context
   binding, nonce/counter behavior, key separation, transcript authentication,
   downgrade resistance and identity binding.
3. Analyze the protocol for active MITM, replay, unknown-key-share, downgrade,
   denial-of-service, room-token leakage, token brute force, and relay
   impersonation threats.
4. Review encrypted identity storage, scrypt parameters, passphrase handling,
   file permissions, legacy migration, backups, rotation and recovery.
5. Test Week 3 and Week 4 relays for connection exhaustion, per-IP spoofing
   behind proxies, malformed frames, slow clients, room exhaustion and cleanup.
6. Review Python/Rust dependencies, CI permissions, action pinning, SBOM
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
  review.

## Out of scope / constraints

No production deployment is authorized by this repository change. The Week 3
room token is a bearer secret and requires TLS (`wss://`) whenever traffic
leaves loopback or a trusted isolated network. The relay sees the token during
admission and can impersonate room members; authenticated admission does not
make the relay trustworthy. The current protocol is not claimed to provide
formal forward secrecy, post-compromise security, metadata privacy, or
production-grade abuse resistance.

## Assessment status

`NOT COMMISSIONED / NOT PERFORMED`. Repository changes cannot substitute for
a qualified independent assessor. The project owner must select an assessor,
agree scope and rules of engagement, authorize test infrastructure, and fund
the engagement.
