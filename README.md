# Datheon — Quantum-Resistant Encrypted Messenger

Datheon is an educational and research project exploring end-to-end encrypted messaging with
post-quantum and classical cryptographic components. It is organized into four modules:
a Rust ML-KEM implementation, a hybrid ratchet experiment, an authenticated WebSocket relay,
and an integrated chat demonstration.

> **Security status:** Datheon has not received an independent cryptographic audit, independent
> ML-KEM cross-implementation validation, or an external penetration test. It is **not approved
> for production or for protecting sensitive information**. Passing project CI is not a security
> certification.

## Repository layout

| Path | Role |
|---|---|
| `Week1/` | Rust ML-KEM-512/768/1024 implementation, tests and WebAssembly demo |
| `week2/` | Python hybrid ratchet experiment (X25519 + ML-KEM-768) |
| `week3/` | User-authenticated WebSocket relay and client |
| `week4/` | Integrated QSecure chat, identity management, terminal and local web UI |
| `scripts/` | Security scanner, CycloneDX SBOM generator, release-attestation verifier and strict SemVer release-tag validator |
| `ops/` | Relay operations, systemd example and centralized audit-forwarding guidance |
| `.github/workflows/` | CI and tagged-release provenance workflows |

## Quick start and tests

Use isolated virtual environments for Python modules. Install only the requirements for the
module being tested.

### Week 1 — Rust / WebAssembly

```sh
cd Week1
cargo test --release
cargo clippy --release -- -D warnings
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown
```

### Week 2 — hybrid ratchet

```sh
cd week2
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
```

### Week 3 — authenticated relay

```sh
cd week3
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python test_relay.py
python test_e2e.py
python load_test.py
```

The relay uses high-entropy per-user bearer credentials. The server stores SHA-256 digests,
not raw credentials. For production-like local testing, prefer a protected registry file
outside the checkout using `DATHEON_RELAY_USERS_FILE` with POSIX mode 0600. Structured
entries can include an `expires_at` Unix timestamp. On POSIX, atomically replace the registry
and send SIGHUP to reload it; changed or removed credentials disconnect active sessions.
Expired credentials are swept every five seconds. On Windows, restart the relay after registry
changes. See [week3/README.md](week3/README.md).

Non-loopback relay binding requires TLS 1.2+ certificate/key configuration. Never send
credentials over plaintext WebSocket on an untrusted network.

### Week 4 — QSecure chat

```sh
cd week4
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python -m unittest test_security.py -v
python -m unittest test_network.py -v
python -m unittest test_protocol_fuzz.py -v
pip install -r requirements-browser.txt
python -m playwright install chromium
python -m unittest test_browser.py -v
python test_native_keyring.py
```

The demonstration relay is loopback-only and does not provide user authentication. Do not
expose it remotely. Native OS keyring support uses the host's macOS Keychain, Windows
Credential Manager, or Linux Secret Service; the keyring must be available and unlocked.
Encrypted identity files are also supported. Review [week4/KEY_MANAGEMENT.md](week4/KEY_MANAGEMENT.md)
before creating, migrating, backing up or rotating identities.

## Cryptographic components and limitations

| Purpose | Component |
|---|---|
| Post-quantum key encapsulation | ML-KEM (FIPS 203) |
| Classical key agreement | X25519 |
| Post-quantum signatures | ML-DSA-65 (FIPS 204) |
| Authenticated encryption | AES-256-GCM |
| Key derivation | HKDF-SHA256 |

The presence of standardized algorithm names does not establish that the complete protocol
or implementation is secure. Week 1 ACVP vectors are regression tests, not NIST validation.
Independent cross-implementation validation and expert cryptographic review remain outstanding.

Week 4 evolves channel keys every 100 messages using a one-way HKDF chain. This is **not**
a complete DH/KEM ratchet and does **not** provide post-compromise security: compromise of
a current key can expose future epochs. Python also cannot guarantee secure erasure of old
key bytes. The relay remains able to observe metadata and deny service.

Week 2 contains a separate experimental X25519 + ML-KEM-768 ratchet prototype. Its own
review documents important limits, including unauthenticated setup, incomplete recovery
against an active attacker, and the need for rollback-protected persistence and independent
cryptographic review. Its tests are research evidence only; it is **not** an approved or
reviewed replacement for Week 4 and does not close the PCS release gate.

## Production security controls already implemented

- Week 3 credential registry supports optional expiry, POSIX SIGHUP reload, atomic validated
  registry replacement, and disconnection of active sessions when credentials are changed,
  removed or expired. Registry file reads use no-follow behavior where supported and validate
  the opened descriptor. Protect the file with host-level ownership and permissions.
- Week 3 has global/per-IP connection limits, message rate limits, explicit room creation and
  invitee allowlists, and structured JSON audit events that exclude credentials, room names
  and ciphertext.
- Week 4 refuses non-loopback relay binds. It is a local demonstration, not a remotely
  authenticated relay.
- Week 4 emits privacy-filtered JSON audit events for connection lifecycle, pairing, expiry,
  protocol errors and rate limiting. An allowlist prevents message content, ciphertext, keys,
  tokens, peer identifiers and safety numbers from entering these events; no SIEM destination
  is configured. Week 4 frame validation also has bounded Hypothesis property-based tests.
- CI covers Python 3.11 and 3.13, Rust tests and Clippy, a WASM build, dependency audits,
  secret scanning, SBOM generation, bounded resource-exhaustion smoke testing, and native
  keyring set/get/delete smoke tests on Ubuntu, Windows and macOS.

- **Workflow dependency lockfile:** direct external action references are SHA-pinned and checked by a CI regression validator. A generated lockfile covering transitive dependencies is not yet onboarded. Follow [`.github/ACTIONS_LOCKING.md`](.github/ACTIONS_LOCKING.md) to generate and verify `.github/workflows/actions.lock` with GitHub's `gh actions-lock` extension before enabling administrator-enforced lockfile policy.

- GitHub Actions third-party dependencies are pinned to commit SHAs. Checkout steps disable
  persisted Git credentials (`persist-credentials: false`); jobs use read-only repository
  permissions except the release attestation job's narrowly scoped OIDC/attestation grants.
  Dependabot is configured to propose updates for Python dependencies, Cargo dependencies and
  GitHub Actions.
- The tagged-release workflow builds a source archive and CycloneDX SBOM and creates GitHub
  artifact provenance attestations. It accepts only strict SemVer 2.0.0 tags prefixed with `v`,
  validated by `scripts/validate_release_tag.py` and regression-tested in CI on Python 3.11 and
  3.13; manual dispatch from a branch is intentionally skipped. Release
  runs are not cancelled once started. **No tagged release or resulting attestation is claimed
  until that workflow is actually run and verified.**
- Relay JSON audit events are written to stdout. The sample systemd unit sends them to
  journald; an operator must configure and verify a SIEM forwarder using mutually
  authenticated TLS. The repository does not configure a live SIEM destination.

See [ops/README.md](ops/README.md) for credential operations, journald and SIEM guidance.
See [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md) and [SYSTEM_HARDENING.md](SYSTEM_HARDENING.md)
for architecture and hardening details.

## CI and supply-chain evidence

GitHub Actions runs the following checks on pushes and pull requests to `main`:

- Python test suites on Python 3.11 and 3.13, including bounded Hypothesis-based Week 4 relay-frame fuzz tests.
- Isolated Playwright browser smoke jobs for Chromium, Firefox and WebKit covering Week 4 UI security headers, token enforcement, basic controls and safe text rendering.
- Rust release tests, Clippy with warnings denied, and WebAssembly compilation.
- Python and Rust dependency audits.
- Security scanner and CycloneDX SBOM generation.
- GitHub CodeQL code scanning through the repository's **default setup** (configured in GitHub repository settings). The repository deliberately does not ship an advanced CodeQL workflow, because GitHub rejects advanced-workflow SARIF uploads while default setup is enabled. Confirm scan completion and triage alerts in the Security tab; a workflow or enabled setting alone is not evidence of a clean scan.
- Native OS keyring integration smoke tests on Linux, Windows and macOS.

Checkout actions in CI and the release workflow set `persist-credentials: false`, so the
checkout token is not left in the local Git configuration for later build/test steps. This
reduces the opportunity for untrusted build commands to reuse the checkout credential; it does
not replace job-level permission scoping or secret isolation.

A green workflow demonstrates only that the configured checks passed for that commit and
runner environment. It is not a capacity benchmark, cryptographic certification, independent
security review, or validation of an operator's host configuration.

## Repository governance and GitHub security settings

Repository-level controls are separate from workflow code. Configure and periodically verify
the protections in [`.github/BRANCH_PROTECTION.md`](.github/BRANCH_PROTECTION.md) and
[`.github/SECURITY_SETTINGS.md`](.github/SECURITY_SETTINGS.md). The administrator checklist
covers required PR reviews and CI checks, strict up-to-date branches, conversation resolution,
force-push/deletion restrictions, release-tag protection, private vulnerability reporting,
secret scanning and push protection, dependency alerts, Actions permissions and secret access.

These are GitHub-hosted settings and cannot be activated by committing documentation. The
connected repository integration did not have permission to verify or change all administrative
settings; do not interpret the checklists as evidence that those controls are enabled. The
latest governance PR (#18) was merged and its CI run completed successfully:
[CI run 52917244186](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52917244186). PR #19, which added this security-settings runbook and the independent release-gate evidence register, was subsequently merged as commit `4ff3c53385a0e62dbf3bbc6a448a635b785ff1c7`. Its latest PR workflow run [52918289399](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52918289399) completed successfully with all six jobs passing. These CI results do not activate repository-admin settings or satisfy the independent external release gates.

## Mandatory external release gates — not completed

The following activities remain **NOT PERFORMED / NOT COMMISSIONED**:

1. Independent ML-KEM validation against a separately maintained implementation for all
   supported parameter sets.
2. Independent cryptographic and protocol review, including side-channel and state-machine
   analysis.
3. Authorized external penetration testing of an isolated, explicitly scoped deployment.

These require qualified independent assessors, written scope and rules of engagement,
authorized test infrastructure, remediation and retesting. The repository includes
[SECURITY_ASSESSMENT_SCOPE.md](SECURITY_ASSESSMENT_SCOPE.md) as a handoff document and
[.github/RELEASE_GATE_EVIDENCE.md](.github/RELEASE_GATE_EVIDENCE.md) as a controlled
acceptance/evidence checklist.
Do not deploy with real sensitive data until these gates are completed and findings resolved.

## Operational security

- Never commit credentials, identity seeds, peer pin files, `.env` files, generated reports,
  or build artifacts.
- Use a secret manager or protected environment injection for credentials. Never put bearer
  tokens or passphrases in shell history, source control or CI logs.
- Restrict access to audit logs; they can contain source IP addresses and usernames.
- Review host ACLs, keyring unlock policy, backups, time synchronization, certificate
  lifecycle, log forwarding and retention on each actual deployment host.
- Rotate credentials and identities after suspected compromise and re-verify peer identity
  out of band.

## Key documentation

| Document | Purpose |
|---|---|
| `ARCHITECTURE.md`, `ARCHITECTURE_DIAGRAMS.md` | Components, data flow and trust boundaries |
| `SECURITY_ARCHITECTURE.md` | Threat model and security controls |
| `SECURITY_COMPLIANCE.md`, `GRC.md` | Compliance gap analysis and governance framework |
| `SYSTEM_HARDENING.md` | Deployment hardening checklist |
| `IT_AUDIT.md` | Project audit findings and recommendations |
| `SECURITY.md` | Vulnerability reporting policy |
| `SECURITY_ASSESSMENT_SCOPE.md` | Independent assessor scope and release gates |
| `Week1/tests/ACVP-PROVENANCE.md` | ACVP regression-vector provenance |
| `Week1/INDEPENDENT_VALIDATION.md` | Independent ML-KEM validation plan |
| `week3/README.md` | Relay credentials, expiry, revocation and TLS |
| `week4/KEY_MANAGEMENT.md` | Identity storage and lifecycle |
| `week4/INCIDENT_RECOVERY.md` | Compromise and recovery procedure |
| `ops/README.md` | Audit-log forwarding and operations |
| `.github/BRANCH_PROTECTION.md` | GitHub branch and release-tag governance checklist |
| `.github/SECURITY_SETTINGS.md` | GitHub security settings and release-attestation verification procedure |
| `.github/RELEASE_GATE_EVIDENCE.md` | Evidence and sign-off criteria for independent release gates |

## License

MIT License. Educational and research use only; not independently audited or production-ready.


## Remaining production-security work — release blockers

The current Week 4 HKDF-only key evolution is not a post-compromise-secure ratchet. The required protocol redesign and acceptance criteria are documented in [week4/POST_COMPROMISE_RATCHET_DESIGN.md](week4/POST_COMPROMISE_RATCHET_DESIGN.md); no PCS implementation or independent approval is claimed.

The SIEM deployment procedure, mTLS requirements, field-minimization guidance and destination-side verification checklist are in [ops/SIEM_FORWARDING.md](ops/SIEM_FORWARDING.md). This is an operational runbook, not evidence of a live SIEM deployment.

The expanded [release-gate evidence register](.github/RELEASE_GATE_EVIDENCE.md) tracks all critical and high-priority gates. The release-attestation verification helper has unit tests in `scripts/test_verify_release_attestations.py` and is now included in CI. Independent ML-KEM validation, independent cryptographic review and authorized penetration testing remain outstanding. GitHub administrator settings remain unverified; tagged-release provenance has not yet been verified against a real release; SIEM forwarding is not deployed. Do not treat CI success or repository documentation as completion of these gates.

### Latest CI evidence for the current hardening branch

GitHub Actions run [52923612166](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52923612166)
completed successfully for the checkout-credential hardening commit `c5f443375661fd304c4a2d3d4a86384a85bd695d`.
This validates the configured CI jobs for that commit only; it does not satisfy independent
security reviews, administrator settings, SIEM deployment or tagged-release provenance.

The follow-up hardening changes in PR #24 were also validated by GitHub Actions run
[52924301282](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52924301282)
against commit `c1e0aad237164d2a1b9efa421cca0ef9947766b6`. All six configured jobs
(Python 3.11, Python 3.13, Rust, and native keyring on Ubuntu, Windows and macOS)
completed successfully. This is CI evidence for that exact commit, not for later commits
and not a substitute for the independent or operational release gates listed above.

### Latest production-security hardening CI evidence

The production-security hardening changes in PR #21 were validated by GitHub Actions run [52921530026](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52921530026) against commit `52fb1c313d6fb9dc025b06d2dca560732cd2ff5d`. The run completed successfully: Rust, Python 3.11, Python 3.13, and native keyring jobs on Ubuntu, Windows and macOS all passed, including the seven-test release-attestation verifier suite. This is CI evidence for that candidate commit only; it does not satisfy independent cryptographic, ML-KEM, penetration-testing, administrator-configuration, SIEM deployment or real-release provenance gates.


### CodeQL configuration correction

The initial custom advanced CodeQL workflow conflicted with the repository's enabled default CodeQL setup. GitHub rejected SARIF processing with: `CodeQL analyses from advanced configurations cannot be processed when the default setup is enabled`. The conflicting workflow was removed so the repository default setup remains the single source of CodeQL analysis configuration. Confirm the default setup's languages, query suite, branch coverage, schedule and alert triage in **Settings → Code security and analysis → Code scanning**. Do not claim CodeQL is clean until the default-setup scans complete and findings are reviewed.


### Release workflow safeguards

The release provenance workflow now runs only for version tags matching strict SemVer 2.0.0 with a `v` prefix, including optional prerelease/build metadata. The validator rejects malformed identifiers and numeric leading zeroes in the version core/prerelease. A dispatch against a branch is skipped. The workflow has a 30-minute job timeout and per-ref concurrency that does not cancel an in-flight provenance run. This reduces accidental non-release attestations and interrupted evidence generation; it does not replace protected tag rules, release approval or verification of the resulting attestations.


### Current repository baseline (2026-12-31)

PR [#24](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/24)
has been merged into `main` as merge commit
`c2d95aeee3b87e68eef16083a2b1fc802ba21ad1`. Its pull-request CI run
[52924744060](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52924744060)
completed successfully with all six configured jobs passing: Rust, Python 3.11,
Python 3.13, and native keyring tests on Ubuntu, Windows and macOS.

The post-merge `main` push run
[52925280576](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52925280576)
subsequently completed successfully. GitHub reports the workflow conclusion as
`success`. This is evidence for the merged `main` commit above only; the current
PR's own checks must pass independently, and CI does not satisfy external release gates.

The repository ruleset API still reports the active `Intern` branch ruleset
(`deletion` and `non_fast_forward` only). The connected integration cannot read
the detailed main-branch protection endpoint, so required reviews and status checks
remain administrator-verification items. The two open Dependabot pull requests
for `getrandom` and `sha3` also remain separate dependency-review work; they
have not been merged as part of this baseline update.


### Dependency update review (2026-12-31)

Two older Dependabot pull requests were inspected and were not merged:

- [PR #6: sha3 0.10.8 → 0.12.0](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/6) is reported by GitHub as `mergeable=false` / `dirty`; its branch is 153 commits behind current `main`, and its original CI run `52911667591` failed.
- [PR #8: getrandom 0.2.15 → 0.4.4](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/8) is reported `mergeable=true` but `mergeable_state=unstable`; its branch is 153 commits behind current `main`, and its original CI run `52911679211` failed.

The current `Week1/Cargo.toml` still pins `sha3 = 0.10.8` and `getrandom = 0.2.15`. These updates are not automatically safe to accept: SHA-3 is on the cryptographic path, and the `sha3` 0.12 update changes its dependency graph and may require API/build compatibility review. The `getrandom` 0.4 update also changes platform backend dependencies. Do not merge either stale PR based on version recency alone. Follow-up inspection confirmed that Dependabot could not update either PR because its branch was protected; recreation was requested, but no fresh branch or validation run has been confirmed.

Recommended remediation is to have Dependabot recreate/rebase each update against current `main`, then run the full supported Rust/CI matrix and inspect the resolved dependency graph, target-platform behavior and relevant cryptographic tests. Retain the existing pinned versions until those checks pass. This is a review finding, not evidence that either dependency version is vulnerable.


### PR #25 CI completion and conflict check (2026-12-31)

The PR #25 workflow run [52925821681](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52925821681) has now completed successfully. All six configured jobs passed: Python 3.11, Python 3.13, Rust (including dependency audit), and native keyring tests on Ubuntu, Windows and macOS. This is CI evidence for the PR head commit `539c8f7e8896c1c69db8b88650251ff3258964f4` only.

The latest comparison confirms this documentation branch is ahead of `main` and zero commits behind. GitHub reports PR #25 as mergeable; its only changed files are this README and `.github/RELEASE_GATE_EVIDENCE.md`. No merge conflict or rebase is indicated, and PR #25 remains open and unmerged. The later CI run [52926472566](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52926472566) did not complete as a full pass: its Rust job was cancelled, while Python 3.11, Python 3.13 and native keyring jobs on Ubuntu, Windows and macOS passed. This run targeted an earlier documentation commit, not the latest PR head. GitHub's workflow-run lookup did not return a run for the latest head at the time of this update. A fresh successful run for the exact latest head is required before treating PR CI as green.


### PR #25 merge and latest validation status (2026-12-31)

PR [#25](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/25) is now **merged** into `main` as `6d29a4ee9eb1ad1a33c93249c0dca6ec7896da1d`. The merge commit is GitHub-verified. Its two-file documentation change is now part of the default branch; the earlier statements in this README describing PR #25 as open/unmerged are superseded by this entry.

Validation for PR head `17233b0d51fdb9c5ed46755b839c69743a120e6d`: CI run [52926995103](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52926995103) had Python 3.11, Python 3.13 and all three native keyring jobs successful; Rust dependency audit was still running at the last check. CodeQL run [52926992981](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52926992981) had actions, JavaScript/TypeScript and Python analyses successful while Rust analysis remained in progress. The merge-triggered `main` CI run [52927147781](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52927147781) was also still running at the last check. These are **in-progress snapshots**, not full green results.

No source-code or cryptographic implementation changes were made in this documentation follow-up. External security gates remain blocked as described in `.github/RELEASE_GATE_EVIDENCE.md`.

### Refreshed main-branch validation and dependency status (2026-12-31)

This section supersedes the earlier point-in-time workflow snapshots and dependency branch counts above. The current main commit at this review is 02c0e024e750038663811e987ab138d3cf0dd163.

- Main CodeQL run [52927230749](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52927230749) completed successfully; Actions, JavaScript/TypeScript, Python and Rust analyses all passed.
- Main CI run [52927231428](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52927231428) remains in progress. Python 3.11, Python 3.13 and native keyring jobs on Ubuntu, Windows and macOS passed; the Rust job was still running at the latest check. Do not describe current-main CI as fully green until that run concludes successfully.
- PR-head CI run [52926995103](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52926995103) subsequently completed successfully, including Rust and all Python/keyring jobs. Its tested head was 17233b0d51fdb9c5ed46755b839c69743a120e6d; it is not a substitute for the current-main run.
- Open Dependabot PRs #6 (sha3) and #8 (getrandom) each remain one commit ahead and 172 commits behind current main, with a diverged comparison. Neither has been rebased/recreated against the current base or validated by current CI. Keep both unmerged; do not force-push protected bot branches or manually accept their lockfile changes without review.

No independent ML-KEM validation, independent cryptographic review, authorized penetration test, production PCS approval, live SIEM receipt, verified tagged-release attestation, or complete administrator-settings evidence is established by these workflow results. Release status remains BLOCKED.


### Repository status refresh after PR #26 (2026-12-31)

PR [#26](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/26) was merged into `main` as `1c79bd1fbc69803c95892fa9937c550cbf394005`. Its README and release-gate evidence updates are part of this baseline.

A fresh push-triggered CI run [52927781882](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52927781882) was **queued** when this snapshot was recorded. No pass is claimed for this commit until the run completes successfully.

Dependabot PRs [#6](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/6) (`sha3`) and [#8](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/8) (`getrandom`) each compare as one commit ahead and 175 commits behind `main`, with `diverged` status. Both are non-mergeable against the current base. Their changes are limited to `Week1/Cargo.toml` and `Week1/Cargo.lock`; preserve current pins until fresh dependency branches are created and API compatibility, lockfile changes and the complete supported-platform CI matrix are reviewed. Do not force-push protected bot branches or merge the stale branches.

The independent ML-KEM validation, independent protocol/cryptographic review, authorized penetration test, approved production PCS, verified GitHub administrator settings, live SIEM receipt and real tagged-release attestations remain outstanding. The release decision remains **BLOCKED**.


### Dependabot stale-PR disposition (2026-12-31)

The stale Dependabot pull requests #6 (`sha3 0.10.8 → 0.12.0`) and #8 (`getrandom 0.2.15 → 0.4.4`) have been **closed without merging**. Both were based on the old main commit `c3de05e2e8a52a0bf9005bcadb526edd066d3926`; a fresh comparison against main commit `e57f0db5268b0e4bad6f5251ca9fb03e415853ba` showed each branch 1 commit ahead / 178 behind and `diverged`. Their original CI runs (52911667591 and 52911679211 respectively) completed with failure. Closing these obsolete PRs is not an acceptance or rejection of the newer dependency versions; it prevents stale lockfile changes being merged.

A closure comment on each PR requests a fresh Dependabot PR against current main. No replacement PR is confirmed yet. Keep `Week1/Cargo.toml` pins at `sha3 = "=0.10.8"` and `getrandom = "=0.2.15"` until replacement PRs receive API/platform review and the full supported CI matrix. The SHA-3 update requires particular care because it changes the digest/crypto dependency graph. The getrandom update changes platform backend dependencies. Do not force-push the protected bot branches.

Main CI run [52950616336](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52950616336) completed successfully for main commit `e57f0db5268b0e4bad6f5251ca9fb03e415853ba`. This validates only the configured CI for that commit; it does not establish cryptographic assurance or close the independent release gates.


### Latest repository review (2026-12-31)

The stale Dependabot PRs #6 (SHA-3) and #8 (getrandom) are now **closed without merging**; neither dependency update was accepted. Their old branches diverged from current main and their original CI runs failed. The existing exact dependency pins remain in place pending fresh, current-base Dependabot proposals and full compatibility review. Documentation of the disposition is tracked in [PR #28](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/28).

At this review, main is `e57f0db5268b0e4bad6f5251ca9fb03e415853ba`; its push CI run [52950616336](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52950616336) completed successfully. PR #28 is two commits ahead and zero behind main, with GitHub reporting it mergeable; its CI run [52951692890](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52951692890) was in progress at the time of this snapshot. No merge is claimed. See the evidence register for the exact remaining release blockers.


#### PR #28 validation follow-up (2026-12-31)

For head commit `8227f51296304430820cbfa6a6a6f5ec0064e2de`, Python 3.11/3.13 and native keyring Ubuntu/Windows jobs passed; Rust and macOS keyring were still running/queued at the latest check. JavaScript/TypeScript, Python and Actions CodeQL analyses passed, but the aggregate CodeQL check returned **neutral** with a warning that the PR scan could not find the Rust default-setup configuration from `main`. Treat Rust code-scanning coverage as unverified for this PR and have a repository administrator inspect the default CodeQL setup; do not add a competing advanced workflow. The PR is still unmerged and requires completion of the remaining checks.


#### Live repository status refresh — 2026-12-31 (PR #28 head)

This entry supersedes earlier PR #28 and Dependabot status snapshots above. The live GitHub review at this point reports:

- Main branch: `e57f0db5268b0e4bad6f5251ca9fb03e415853ba`.
- PR [#28](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/28) is open and unmerged at head `95c2ff8e7ffab2acd78403b7caccb1485f29d2d8`. It is 6 commits ahead and 0 behind main; GitHub reports it mergeable. No merge is claimed.
- Latest PR #28 CI run [52952183360](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52952183360) targets that exact head. At the latest inspection the run was queued/starting, with Python 3.11, Python 3.13 and Rust jobs still running and Ubuntu/Windows native keyring jobs successful. Do not record the full matrix as passed until the workflow concludes successfully; verify the macOS job and all remaining steps in the final run.
- Dependabot PRs [#6](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/6) (`sha3`) and [#8](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/8) (`getrandom`) are closed and unmerged. Keep current pins until fresh proposals target current main and pass API compatibility, lockfile, dependency-audit and supported-platform CI review.
- The PR CodeQL warning about missing Rust default-setup configuration remains an administrator follow-up. A neutral aggregate result is not proof of complete Rust scanning coverage.

The documentation PR contains no dependency or cryptographic implementation changes. External ML-KEM validation, independent cryptographic/protocol review, authorized penetration testing, production PCS approval, verified repository security settings, live SIEM receipt and tagged-release attestation verification remain release blockers.


#### Branch and tag governance follow-up (2026-12-31)

A fresh read of active repository ruleset `30953712` found only branch deletion and non-fast-forward protections; the returned ruleset did not require pull requests, approvals or CI checks. No tag-targeting ruleset was returned. The GitHub connection cannot write administrative rulesets, and reading main branch protection returned HTTP 403. The repository owner must apply and verify the recommended main-branch required-PR/check rules and a separate `v*` tag ruleset in `.github/SECURITY_SETTINGS.md`. These controls are not claimed as applied.


### PR #28 merge and post-merge validation snapshot (2026-12-31)

PR [#28](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/28) was merged into `main` on 2026-12-31 as `1978a0b3112a5a14c4be0a22b1d6298b99d6b424`. Its README, release evidence and security-settings runbook updates are now in the default branch. At the time of this snapshot, the repository had no open pull requests; Dependabot PRs #6 (`sha3`) and #8 (`getrandom`) remained closed and unmerged.

Post-merge CI run [52952691420](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52952691420) and CodeQL run [52952690491](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52952690491) target this exact main commit. At the latest inspection, Rust was in progress and the other CI jobs and CodeQL analyses were queued. These are not completed validation results; recheck the runs before a release decision. The PR #28 head CI run also remained in progress at the time of inspection.

PR #29 merged successfully. PR #30 is now open with additional assurance evidence automation; its CI and CodeQL checks are pending, so it must not be treated as merged or fully validated. Independent ML-KEM validation, independent cryptographic/protocol review, authorized penetration testing, an approved production PCS design, verified repository settings, live SIEM receipt and tagged-release attestation verification remain outstanding. Release status remains **BLOCKED**.


## External security assurance work packages

The repository now contains an actionable engagement and evidence pack under [security/assurance](security/assurance/README.md). It defines the independent ML-KEM interoperability matrix, cryptographic review work order, authorized penetration-test scope, production PCS acceptance gate, SIEM deployment evidence record and GitHub governance verification checklist.

These materials prepare work for qualified independent assessors, SIEM/service owners and repository administrators. They do not claim that those engagements or environment changes have happened. Current status remains: ML-KEM validation and cryptographic review not commissioned; penetration testing not authorized or commissioned; production PCS not approved or implemented; SIEM not deployed and receipt not verified; GitHub administrator controls not fully verified; no authorized release attestation evidence recorded.

PR [#29](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/29) was merged on 2026-12-31 at `f8077bf58219b14db47ba071004d331ba469e596`. At the latest repository check, main CI run [52953357845](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52953357845) was still running: Windows, macOS and Ubuntu keyring jobs had passed; Python 3.11, Python 3.13 and Rust were in progress. Do not infer a full matrix pass until the run completes successfully. Release remains **BLOCKED** pending the external and administrative evidence listed above.


### Machine-checked external assurance evidence

The external assurance work packages have a machine-readable status register at [security/assurance/evidence-register.json](security/assurance/evidence-register.json). CI validates its schema and runs negative/positive tests for the fail-closed validator. A work package cannot be marked `PASS` without an accountable owner, independent verifier, canonical completion date, reviewed commit SHA and at least one valid HTTPS evidence URL with a host. The validator also rejects malformed evidence URLs (including embedded credentials), duplicate IDs, non-canonical dates and invalid schema types for every lifecycle status. CI includes negative and positive tests. This check enforces record completeness only; it does not authenticate the evidence publisher or claim that an external review, penetration test, SIEM deployment or administrator action has occurred.


### Assurance validator CI regression follow-up (2026-12-31)

The first CI run for PR #31 (run [52954189440](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/52954189440)) exposed a defect in the canonical-date regular expression: an over-escaped pattern rejected valid `YYYY-MM-DD` dates, causing the assurance-register validation step to fail on both Python 3.11 and 3.13. The validator has been corrected to use the intended digit pattern, and a focused regression test now checks that a valid date is accepted while malformed and impossible dates are rejected. Other CI jobs in that run passed, but the workflow conclusion was failure. A new CI run for the corrected PR head must complete successfully before merge; no pass is inferred from the fix being pushed.

PR [#31](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/31) remains an open validation-hardening change until its corrected head passes CI and the configured CodeQL checks. Repository release status remains **BLOCKED** by the independent cryptographic, ML-KEM, penetration-testing, production PCS, GitHub administrator, SIEM and release-attestation gates listed above.


## Security follow-up and current implementation status

The security branch adds a hard-link defense for private identity and peer-pin files.
The pin writer validates the opened file descriptor before truncating it, and a
regression test checks that a hard-linked target is not modified. Week 4 now emits
privacy-filtered JSON audit events for connection lifecycle, pairing, expiry, protocol
errors and rate limiting. It also has Hypothesis property-based tests over arbitrary
byte frames and generated JSON objects, alongside malformed-input regression cases.
These bounded tests are not a substitute for longer-running coverage-guided fuzzing
or an independent security assessment.

The following controls remain release blockers or operator tasks:

- Week 4's local relay is unauthenticated and has no TLS. It must remain bound to
  loopback; use the separate Week 3 relay for authenticated network experiments,
  with TLS enabled for non-loopback traffic.
- Week 4's periodic HKDF chain is not a complete post-compromise-secure DH/KEM
  ratchet. The redesign specification in
  [week4/POST_COMPROMISE_RATCHET_DESIGN.md](week4/POST_COMPROMISE_RATCHET_DESIGN.md)
  is a design document, not an implementation.
- Isolated Playwright smoke tests now run against Chromium, Firefox and WebKit and exercise
  the Week 4 UI, security headers, token rejection and text-only rendering. Deeper browser
  threat testing and independent browser security review remain outstanding.
- Independent ML-KEM cross-implementation validation, independent cryptographic
  review, and an authorized external penetration test remain outstanding.
- GitHub branch protection, required checks, secret scanning, push protection and
  repository rulesets must be verified by an administrator in GitHub settings.
  Documentation and CI workflows do not activate those hosted settings.

Run the Week 4 network regression suite with
`cd week4 && python -m unittest test_network.py -v`. Review the exact CI run for
the pushed commit before treating the change as validated. A passing test suite is
not cryptographic certification or approval for production use.


### CI dependency pin correction — 2027-01-01

The first CI run for PR #33 exposed a dependency-resolution failure before the Week 4
tests could execute: `hypothesis==6.184.1` was not available from the package index
used by the GitHub Actions runners. The pin has been corrected to `6.179.0`, a
version listed by that index. The Rust job passed in that run; the Python matrix,
native-keyring jobs and Chromium browser job failed at dependency installation and
therefore did not execute their tests. A fresh workflow run for the corrected branch
head is required. Do not interpret the dependency correction as a passing test result.

This paragraph is a historical incident record. PR #33 was subsequently
corrected and merged into `main` on 2027-01-01 as merge commit
`f9fade8c6621e7938a4733e71e44157d032763fc`. Its corrected PR workflow run
[53080189601](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53080189601)
completed successfully across Python, Rust, native keyring and browser jobs. The
merge-triggered `main` run [53080424084](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53080424084)
subsequently completed successfully. The later PR #34 workflow run
[53081234700](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53081234700)
also passed all nine jobs on commit `ae0514ac3b61fe85a169ddc1ecdf2db8330cb0f0`.
External cryptographic review, ML-KEM interoperability validation, authorized
penetration testing, production PCS approval, SIEM deployment and
administrator-applied repository protections remain separate release gates.


### Cross-browser and CI regression follow-up — 2027-01-01

The first run after correcting the Hypothesis pin exposed a test-fixture issue:
the paired-relay regression test asserted EOF on the first socket without first
consuming the valid role-banner frame sent when the pair is established. The
test now consumes and validates that frame before checking that malformed input
closes both sockets. This corrects the test's protocol expectations; it does not
weaken frame validation.

The browser job now uses the supported `ubuntu-24.04` runner instead of the
moving `ubuntu-latest` alias, which had resolved to Ubuntu 26.04 unsupported by
the pinned Playwright version. The browser suite is parameterized and runs
Chromium, Firefox and WebKit. The three matrix checks must all pass before
cross-browser coverage is considered validated.




### CI workflow supply-chain guard — 2027-01-01

The CI pipeline now runs `scripts/validate_workflow_security.py` and its regression
tests. The validator fails closed if a workflow has no explicit top-level permission
declaration or if an external GitHub Action/reusable workflow is referenced by a
mutable tag or branch instead of a full 40-character commit SHA. Local repository
actions remain allowed. This protects the direct workflow references in the checked
workflow files; it does not verify transitive action dependencies, prove the identity
of an upstream repository, lock runner images, or replace GitHub's action dependency
lockfile and allowed-actions policies. The validator also rejects top-level write
permission scopes and unsupported inline permission syntax, with regression tests
for both escalation cases.

The new guard is a repository-side regression check, not an administrative policy.
Keep the GitHub Actions default token permission read-only, retain narrow job-level
release permissions, review Dependabot action updates before merging, and consider
adopting GitHub's generated `.github/workflows/actions.lock` with `gh actions-lock`
when that tooling is available to the maintainers.

The corrected PR #34 CI run
[53081234700](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53081234700)
completed successfully for head commit `ae0514ac3b61fe85a169ddc1ecdf2db8330cb0f0`.
All nine jobs passed, including Python 3.11/3.13, Rust tests, Clippy, WASM
compilation, dependency audits, workflow-pin validator and regression tests,
native keyring tests on Linux/Windows/macOS, and Chromium/Firefox/WebKit.

### Workflow guard regression and correction — 2027-01-01

The first PR #34 validation run found a parser defect in the newly added workflow
supply-chain guard: its `uses:` matcher did not account for the YAML list marker
(`- uses:`) used by action steps. As a result, two guard regression tests failed
on both Python 3.11 and 3.13. The repository's actual workflow scan passed, but
the regression suite correctly blocked the PR. The matcher has been corrected
to recognize both step-level action references and job-level reusable workflow
references, and a regression test now covers a mutable reusable-workflow ref.
A fresh PR workflow run must pass before this guard is considered validated.


### Workflow permission-escalation guard — 2027-01-01

A follow-up review found that checking only for a top-level `contents: read`
entry could still allow another top-level permission scope to be set to `write`.
The workflow validator now requires a supported top-level permission mapping with
`contents: read` and rejects any other top-level `write` scope or unsupported
inline permission syntax. Regression tests cover both cases. This is deliberately
a conservative parser for the repository's current workflow syntax, not a general
YAML parser; future workflow syntax changes should update the validator and tests
together. Job-level permissions remain separately scoped and must be reviewed
against the needs of each job.

### Current hardening-branch validation — 2027-01-01

PR [#34](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/34)
head `f0e609bbcbe0f15fc5e8f77485d4bea335f4fabf` was validated by GitHub Actions
run [53082420093](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53082420093).
All nine jobs completed successfully: Python 3.11 and 3.13, Rust tests/Clippy/WASM,
Ubuntu/Windows/macOS native keyring, and Chromium/Firefox/WebKit browser security.
The run also passed the workflow pin/permission validator, assurance-register
validation, release helper tests and dependency audits. This evidence applies to
that exact commit only; later commits require their own successful checks.

The branch comparison against `main` reports 17 commits ahead and 0 behind, and
GitHub currently reports the PR as mergeable. No merge was performed as part of
this validation. The transitive Actions lockfile, administrator-applied branch
and tag protections, independent cryptographic/ML-KEM reviews, authorized
penetration test, production PCS approval, SIEM deployment and real-release
attestation verification remain separate open gates.


### Latest hardening-branch validation refresh — 2027-01-01

The current PR #34 head is `a6237c8f80dcb458874e2eab7eeb7729a88c6be6`. GitHub Actions run [53083992633](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53083992633) completed successfully with all nine jobs passing: Python 3.11/3.13, Rust, native keyring on Ubuntu/Windows/macOS, and browser security on Chromium/Firefox/WebKit. This run validates the current head and supersedes the earlier in-progress snapshot; it does not satisfy independent cryptographic, ML-KEM, penetration-testing, SIEM, production PCS, administrator-governance, transitive action-lockfile or real-release attestation gates.

The live PR comparison reports 20 commits ahead and 0 behind `main`; GitHub reports the PR mergeable and no merge conflict. PR #34 remains open and unmerged. The transitive Actions lockfile has not been generated because the authenticated `gh actions-lock` tooling and online verification are not available in this repository-editing session. Do not fabricate lockfile metadata or enable an enforcement policy without a verified generated lockfile.


### PR #34 merge and post-merge validation — 2027-01-01

PR [#34](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/34)
was merged into `main` as commit
`65b8a334ca3eec1cedfe1a1370ba64937e758e4a`. The merge incorporated the
workflow direct-SHA/permission validator, regression tests, action-locking
runbook and the preceding README refresh. This supersedes the earlier snapshot
above that described PR #34 as open and unmerged.

The PR-head CI run
[53084401522](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53084401522)
targets head `3ee1861e5a8577b60499a1a8c4a6b5c77c0288c4`. At this status
refresh, Python 3.11/3.13, Rust-independent browser checks (Chromium, Firefox,
WebKit), and native keyring checks on Ubuntu, Windows and macOS had passed;
the Rust job was still running. The run must not be recorded as fully passed
until GitHub reports its final conclusion.

The merge-triggered main CI run
[53084486910](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53084486910)
and CodeQL run
[53084486424](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53084486424)
target the merge commit above and were still in progress at this snapshot.
Recheck both before claiming the merged main baseline is fully green.

The PR branch now compares as one commit behind `main` because `main`
contains the merge commit; this is expected after merge, not an unresolved
content conflict. PR #34 is closed and merged. No additional conflict
resolution was required. The external release gates listed above remain
open: independent ML-KEM validation, independent cryptographic review,
authorized penetration testing, production post-compromise recovery approval,
administrator-verified GitHub governance, live SIEM receipt, generated and
verified transitive Actions lockfile, and real tagged-release attestation
verification. CI success cannot substitute for these gates.


### Verified PR #34 and current post-merge checks — 2027-01-01

The final PR #34 CI run [53084401522](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53084401522) has now completed successfully on head `3ee1861e5a8577b60499a1a8c4a6b5c77c0288c4`. All nine jobs passed, including Python 3.11/3.13, Rust, native keyring on Ubuntu/Windows/macOS and browser security on Chromium/Firefox/WebKit. This supersedes the immediately preceding in-progress snapshot.

At this refresh, the merge-triggered main CI run [53084486910](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53084486910) had all non-Rust jobs passed and Rust still in progress. CodeQL run [53084486424](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53084486424) had Python, JavaScript/TypeScript and Actions analyses completed successfully, with Rust analysis still in progress. The documentation PR #35 CI run [53084579716](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53084579716) had eight jobs passed and Rust still in progress. Recheck these runs for final conclusions; none is claimed fully green in this snapshot.

PR #35 contains a documentation-only README update. Its branch compares one commit ahead and zero behind `main`; GitHub reports it mergeable with no conflict. Do not merge it until its own CI completes successfully. All external release gates remain open as stated above.


### Main-branch CI and CodeQL confirmation; PR #35 refresh — 2027-01-01

The merge-triggered main CI run [53084486910](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53084486910) completed successfully on merge commit `65b8a334ca3eec1cedfe1a1370ba64937e758e4a`; all nine jobs passed. CodeQL run [53084486424](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53084486424) also completed successfully, including Python, JavaScript/TypeScript, Rust and Actions analyses. These results supersede the earlier in-progress snapshot above.

PR [#35](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/35) remains an open, documentation-only README update. Its current head is `52e2954c170eef4aa3c3892a22a0ccc95d1a333c`; the branch compares 2 commits ahead and 0 behind `main`, and GitHub reports it mergeable. The current PR CI run [53084719358](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53084719358) has eight of nine jobs successful; the Rust job is still in progress. Do not mark PR #35 CI as passed or merge it until the current head's run completes successfully. This README refresh will create a new head and therefore requires a fresh CI run.

No unresolved file conflict is reported by the current PR comparison. The open external release gates remain unchanged: authenticated generation and verification of the transitive GitHub Actions lockfile; administrator-applied branch, status-check and release-tag protections; independent ML-KEM interoperability validation and cryptographic review; authorized penetration testing; production post-compromise-secure ratchet design and approval; live SIEM receipt; and verified release provenance/attestation. These require maintainer credentials, external assessors, service-owner evidence or an actual release and cannot be truthfully completed by repository-only edits.

### PR #35 merge and current main validation — 2027-01-01

PR [#35](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/35) was merged into `main` as merge commit `ef3c64f948e864b2e709f410ade8775444976a6b`. The PR-head CI run [53085018275](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53085018275) completed successfully before merge. This supersedes earlier README snapshots that described PR #35 as open.

The merge-triggered main CI run [53085344976](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53085344976) and CodeQL run [53085344528](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53085344528) are in progress at this documentation refresh. Do not report either as passed until GitHub publishes a successful final conclusion.

The assurance evidence register now explicitly tracks the transitive GitHub Actions lockfile as BLOCKED. Direct SHA pinning is not equivalent to transitive dependency locking. The tool-generated lockfile must be created and verified by an authenticated maintainer; no lockfile data has been fabricated. External assessment, SIEM, production PCS, release-attestation and administrator-only governance gates remain open.


### PR #36 merge and latest post-merge validation — 2027-01-01

PR [#36](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/36)
was merged into `main` as commit `0e4f6c94a6919eebc3b5a38721c82f7c327de9a7`. Its PR-head CI run
[53085412285](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53085412285)
completed successfully with all nine jobs passing. The merge-triggered main CI
run [53086161017](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086161017)
and CodeQL run
[53086160678](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086160678)
were still in progress at this refresh; the Rust CI and Rust CodeQL jobs had not
yet completed. Do not record either run as fully successful until GitHub reports
its final conclusion.

The merge does not close the outstanding supply-chain and external assurance
gates. The generated transitive Actions lockfile still requires authenticated
maintainer generation and verification; GitHub branch/tag governance still
requires administrator evidence; independent ML-KEM and cryptographic reviews,
authorized penetration testing, production PCS approval, SIEM-side receipt and
real-release attestation verification remain open. No production deployment or
external engagement is claimed.


### Validation status correction — PR #37 refresh — 2027-01-01

A later poll confirms that the merge-triggered CodeQL run
[53086160678](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086160678)
completed successfully, including Rust, Python, JavaScript/TypeScript and Actions
analysis. The merge-triggered main CI run
[53086161017](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086161017)
still had its Rust job running; its other eight jobs passed. PR #37's CI run
[53086378938](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086378938)
and dynamic CodeQL run
[53086376299](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086376299)
were also still in progress at this poll. Do not treat either PR #37 run or
the main CI run as fully passed until its final conclusion is successful.


### Final post-merge CI correction and PR #37 validation — 2027-01-01

A fresh status check supersedes the earlier in-progress snapshot above. Main-branch CI
[53086161017](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086161017) completed successfully for merge commit
`0e4f6c94a6919eebc3b5a38721c82f7c327de9a7`; all nine jobs passed, including Rust, both Python versions, all three
browser engines and native keyring checks on Ubuntu, Windows and macOS. Main CodeQL
[53086160678](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086160678) also completed successfully for that merge commit,
covering Rust, Python, JavaScript/TypeScript and GitHub Actions.

PR #37's latest-head CI run [53086460133](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086460133) and CodeQL run
[53086459365](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086459365) were still in progress at this check. On CI,
the three native-keyring jobs had passed while the browser, Python and Rust jobs
were still running. On CodeQL, Python and Actions analyses had passed while Rust
and JavaScript/TypeScript analyses were still running. These are not final PR
results; recheck the exact head before merge.

The branch comparison reports four commits ahead and zero behind `main`,
with GitHub reporting the PR as mergeable. No file conflict is reported.
The remaining supply-chain, administrator-only, independent-assessment, production
PCS, SIEM and release-attestation gates remain open as described above.


## Current repository validation — 2027-01-01

PR [#37](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/37) has been merged into `main` as merge commit `0dae2426ae75e42dcd4f6b481cf1151aa39e04f2`. Its exact-head CI run [53086573610](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086573610) passed all nine jobs, and its CodeQL run [53086569995](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53086569995) passed all four analyses.

The merge-triggered main-branch CI run [53087616179](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53087616179) and CodeQL run [53087615704](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53087615704) were still in progress at this status check. Their final results are deliberately not inferred from partial job completion; recheck the linked runs before treating the merge commit as fully validated.

The remaining production-release gates are unchanged: authenticated generation and CI verification of the transitive GitHub Actions lockfile; administrator-verified branch, status-check and release-tag protections; independent ML-KEM interoperability validation and cryptographic review; authorized penetration testing; an independently reviewed production post-compromise-secure ratchet; SIEM deployment with destination-side receipt; and verification of provenance for an actual tagged release. These require maintainer/admin access, independent assessors, operational infrastructure or real release evidence. Documentation and green CI do not close them.


### Validation correction — final PR #37 merge checks — 2027-01-01

The in-progress status recorded in the preceding snapshot is superseded by final GitHub Actions results. The merge-triggered main CI run [53087616179](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53087616179) completed successfully with all nine jobs passing, including Rust. Main CodeQL run [53087615704](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53087615704) completed successfully with all four analyses passing, including Rust.

The subsequent README refresh PR #38 head `4f7a1b003758b897522dcd69fff7b2045a4e1c53` was also validated: CI run [53087693964](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53087693964) passed all nine jobs, and CodeQL run [53087690221](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53087690221) passed all four analyses. The branch compares one commit ahead and zero behind `main`; GitHub reports it mergeable. These results validate only the cited commits and configured checks. They do not close the external, operational or administrator-only release gates listed above.

No new production code change is justified by these results alone. In particular, do not fabricate an Actions transitive lockfile, administrator policy, independent cryptographic assessment, authorized penetration-test result, deployed SIEM receipt, production PCS ratchet approval or release-attestation evidence. Those require authenticated maintainer/admin access, independent assessors, deployed infrastructure or a real authorized release.


## PR #38 merge and current main validation — 2027-01-01

PR [#38](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/38) was merged into `main` as commit `01b3a8628eb6600c429a544f982098f4331fe13e`. Its final PR-head CI run [53090773488](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53090773488) completed successfully with all nine jobs passing, including Rust, Python 3.11/3.13, Chromium/Firefox/WebKit browser security and native keyring on Ubuntu/Windows/macOS.

The merge-triggered main-branch CI run [53093929070](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53093929070) subsequently completed successfully with all nine jobs passing. This is validation of the merged main commit for the configured CI suite; no new CodeQL result for the merge commit is claimed here.

PR #38's merge incorporates the README validation correction and retains the outstanding production-security gates. Authenticated transitive Actions lockfile generation, administrator-verified branch/tag protections, independent ML-KEM and cryptographic review, authorized penetration testing, production PCS ratchet approval, SIEM deployment with destination-side receipt, and real-release provenance verification remain open. Do not mark these gates complete without their required evidence.


### Final validation correction — PR #39 and merged main — 2027-01-01

The merge-triggered main CI run [53093929070](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53093929070) has now completed successfully: all nine jobs passed, covering Python 3.11/3.13, Rust, Chromium/Firefox/WebKit browser security, and native keyring on Ubuntu, Windows and macOS. The SBOM generation and upload steps ran successfully in the Python 3.13 job.

The preceding README-only PR #39 head `45aa8a1a55879a4fb82f66ea75548e1fc03860d2` had a completed successful CI run [53093988958](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53093988958). The subsequent README evidence-correction commit `4acf6c7579f0f0dc11664561b4ed92f9f24753d2` passed all nine CI jobs in run [53096477002](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53096477002). No new CodeQL result is asserted for either commit in this update.

The branch comparison after the README evidence refresh reports three commits ahead and zero behind `main`. GitHub reports the PR mergeable; no divergence is reported. These CI results validate configured automated checks only. They do not close the outstanding transitive Actions lockfile, administrator-only governance, independent ML-KEM/cryptographic review, authorized penetration testing, production PCS ratchet, deployed SIEM receipt, or real tagged-release provenance gates.


### Latest README validation refresh — 2027-01-01

The latest README evidence-correction commit `4acf6c7579f0f0dc11664561b4ed92f9f24753d2` completed CI run [53096477002](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53096477002) successfully. All nine jobs passed: Python 3.11 and 3.13, Rust, Chromium/Firefox/WebKit browser security, and native keyring on Ubuntu, Windows and macOS. This confirms the documented correction commit only; the next README-only update, if any, requires its own validation.

The branch comparison at this review reported three commits ahead and zero behind `main`, and GitHub reported the PR mergeable. The repository's configured CI is green, but no new CodeQL result is claimed. External and administrator-dependent release gates remain open as described in the assurance register.


### Latest PR #39 head CI confirmation — 2027-01-01

The current PR #39 head before this README refresh, commit `40427e0b76bd757eb600fe951717ae2f24f71278`, completed pull-request CI run [53101234502](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53101234502) successfully. All nine jobs passed: Python 3.11 and 3.13, Rust, browser security on Chromium/Firefox/WebKit, and native keyring checks on Ubuntu, Windows and macOS. The Python 3.13 job also completed the configured dependency/security checks, assurance-evidence validation and CycloneDX SBOM generation/upload steps. Some platform-specific steps are intentionally skipped where not applicable; the containing jobs passed.

This result applies to the exact commit above. The README update that records it creates a new commit and must receive its own CI validation. The PR branch comparison at this check reports four commits ahead and zero behind `main`; GitHub reports it mergeable. No content conflict is reported by that comparison. Outstanding external and administrator-dependent gates remain open; this CI result does not constitute cryptographic certification, independent assessment, production PCS approval, SIEM deployment, GitHub administrator-policy verification or tagged-release provenance.


### Latest PR #39 CI validation — 2027-01-01

The current PR #39 head before this README update, commit `50c1eef37d0e31fb7a8e9df4d65efc51dc19f7e3`, completed pull-request CI run [53102289427](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53102289427) successfully. All nine jobs passed: Python 3.11 and 3.13, Rust (including the dependency audit), browser security on Chromium/Firefox/WebKit, and native keyring checks on Ubuntu, Windows and macOS. The Python 3.13 job completed dependency auditing, workflow-pin/permission validation, security scanning, assurance-register validation, release-helper tests, and CycloneDX SBOM generation/upload. Platform-specific steps are skipped where not applicable; the containing jobs passed.

This CI result applies to the exact commit above. This README-only evidence update creates a new commit and requires its own CI run. At the time of this update, PR #39 compares five commits ahead and zero behind `main`; GitHub reports it mergeable, with no branch divergence. The PR remains open and unmerged. No new CodeQL result is asserted. All external and administrator-dependent release gates remain open: authenticated transitive Actions lockfile generation, administrator-verified branch/tag protections, independent ML-KEM validation and cryptographic review, authorized penetration testing, production PCS ratchet implementation and approval, SIEM deployment with destination-side receipt, and real tagged-release provenance verification. CI success does not close these gates.


### PR #39 merge and latest main CI validation — 2027-01-01

PR [#39](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/39) was merged into `main` as commit `fe1a4c49c22e310830ff82dbbc7d8a8f90b93496`. The merged change updates this README with the preceding validation evidence; it does not change application or cryptographic behavior.

The exact PR #39 head `59a1568716d9369cad753d8596e105293c837718` completed CI run [53103034056](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53103034056) successfully: all nine configured jobs passed, covering Python 3.11/3.13, Rust, Chromium/Firefox/WebKit browser security, and native keyring on Ubuntu, Windows and macOS. The merge-triggered main-branch CI run [53103535249](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53103535249) also completed successfully with all nine jobs passing.

This evidence applies to the exact commits and configured CI checks above. No new CodeQL result is asserted for merge commit `fe1a4c49c22e310830ff82dbbc7d8a8f90b93496`. The merge does not close the outstanding release gates: authenticated transitive GitHub Actions lockfile generation, administrator-verified branch/tag protections, independent ML-KEM validation and cryptographic review, authorized penetration testing, production PCS ratchet implementation and approval, SIEM deployment with destination-side receipt, and real tagged-release provenance verification. Their statuses remain as recorded in the assurance evidence register; no external assessment, admin configuration, SIEM deployment or release attestation is claimed.


### PR #40 merge and current main CI validation — 2027-01-01

PR [#40](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/pull/40) was merged into `main` as commit `dbd9855c41da7d5ba03d867a2a67cb8cff2a7ef0`. Its README-only change records the PR #39 merge and its completed CI evidence.

The merge-triggered main-branch CI run [53105198038](https://github.com/ShashankD210/Datheon-Quantum-Resistant-Encrypted-Messenger-with-Post-Quantum-Cryptography/actions/runs/53105198038) completed successfully. All nine jobs passed: Python 3.11 and 3.13, Rust, browser security on Chromium/Firefox/WebKit, and native keyring on Ubuntu, Windows and macOS.

This result applies to the exact main commit above and the configured CI suite. It is not a cryptographic certification or independent security assessment. No new CodeQL result is asserted. The assurance register remains authoritative: authenticated transitive Actions lockfile generation, administrator-verified branch/tag protections, independent ML-KEM validation, independent cryptographic review, authorized penetration testing, production post-compromise-secure ratchet implementation and approval, deployed SIEM forwarding with destination-side receipt, and authorized release-attestation verification remain open. Do not treat this CI success as closing those gates.
