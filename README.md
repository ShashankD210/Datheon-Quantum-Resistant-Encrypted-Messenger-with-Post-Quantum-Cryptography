# Datheon — Quantum-Resistant Encrypted Messenger

Post-quantum cryptography learning project: an end-to-end encrypted messenger built around
ML-KEM (FIPS 203), X25519, ML-DSA-65 (FIPS 204), and AES-256-GCM. Organized as four weekly
modules, from the KEM primitive up to a verified chat client, with full security documentation,
system hardening, IT audit findings, GRC framework, and an automated security scanner.

> **Warning:** This is a learning project. It is **not security audited** and must not be used
> to protect real data.

## Repository layout

| Module | Language | Role |
|--------|----------|------|
| `Week1/` | Rust + WebAssembly | ML-KEM (FIPS 203) key-encapsulation primitive |
| `week2/` | Python | Hybrid double ratchet (X25519 + ML-KEM-768) |
| `week3/` | Python | Zero-knowledge WebSocket relay |
| `week4/` | Python + HTML/JS | QSecure chat: hybrid handshake, session, relay client, terminal + web UI |
| `scripts/` | Python | Security scanner (URL/IP/secret detection, JSON/HTML/PDF reports) |
| `security_reports/` | — | Generated security scan reports (gitignored) |

### Week 1 — ML-KEM primitive (Rust/WASM)

Implements ML-KEM-512/768/1024 (FIPS 203): field arithmetic mod 3329, NTT, encoding/sampling,
inner PKE, KEM with input checks and implicit rejection, plus WASM bindings and a Node demo.
NIST ACVP test vectors are committed (`Week1/tests/vectors.txt`) so tests run offline.

    cd Week1
    cargo test --release -- --nocapture
    cargo clippy --release -- -D warnings
    rustup target add wasm32-unknown-unknown
    cargo build --release --target wasm32-unknown-unknown
    node web/demo.mjs

### Week 2 — Hybrid double ratchet (Python)

X25519 Diffie-Hellman combined with ML-KEM-768 encapsulation, mixed via HKDF-SHA256 into a root
key; per-message chain keys derive AES-256-GCM keys/nonces. Strict sequence numbers, bounded
skipped-message cache, thread-locked sessions, copy/pickle blocked.

    cd week2
    pip install -r requirements.txt
    python -m pytest -q

### Week 3 — WebSocket relay (Python)

Untrusted relay that pairs two clients per room and forwards opaque binary frames. Clients swap
X25519 public keys and derive per-direction AES-256-GCM keys; the relay never sees plaintext.

    cd week3
    pip install -r requirements.txt
    python test_relay.py
    python test_e2e.py
    python server.py          # terminal 1
    # Configure DATHEON_RELAY_USERS on the server (see week3/README.md)
    DATHEON_RELAY_USERNAME=alice DATHEON_RELAY_CREDENTIAL="$ALICE_CRED" \
      DATHEON_ROOM_INVITEE=bob python client.py create myroom
    DATHEON_RELAY_USERNAME=bob DATHEON_RELAY_CREDENTIAL="$BOB_CRED" \
      python client.py join myroom

### Week 4 — QSecure chat (Python + web UI)

Full integrated messenger: ML-KEM-768 + X25519 hybrid handshake signed with ML-DSA-65;
AES-256-GCM channels with strict sequence numbers; safety numbers compared out of band and
pinned to a `.pin` file; classical BB84 demonstration; terminal and local web clients.

    cd week4
    pip install -r requirements.txt
    python -m unittest test_security.py -v   # security tests
    python -m unittest test_network.py -v    # network tests
    python relay.py                          # terminal 1
    python web.py                            # terminal 2 (open the printed link)
    python terminal.py                       # terminal 3

Compare safety numbers, then press "Numbers match" (or `/verify`). Later runs recognize the
pinned peer automatically.

### Scripts — Security scanner

Scans the codebase for URLs, IP addresses, and hardcoded secrets. Generates reports in JSON,
HTML, and PDF formats. Integrated into GitHub Actions CI.

    pip install reportlab jinja2 yara requests
    python scripts/scan_secrets.py

Reports are written to `security_reports/` (gitignored):
- `latest.json` — machine-readable findings
- `latest.html` — human-readable report with severity color-coding
- `latest.pdf` — printable report with summary and detailed tables

## Cryptographic suite

| Purpose | Algorithm | Standard |
|---------|-----------|----------|
| Key encapsulation (post-quantum) | ML-KEM-768 | FIPS 203 |
| Ephemeral Diffie-Hellman | X25519 | RFC 7748 |
| Digital signatures (post-quantum) | ML-DSA-65 | FIPS 204 |
| Symmetric encryption | AES-256-GCM | NIST SP 800-38D |
| Key derivation | HKDF-SHA256 | RFC 5869 |
| Message-key derivation | HMAC-SHA256 | RFC 2104 |
| Hash | SHA-256 / SHA3 | FIPS 180-4 / FIPS 202 |

The hybrid construction breaks only if both the classical (X25519) and post-quantum (ML-KEM)
components are broken.

## Trust model

- **Clients hold all keys** — the relay never sees plaintext or private key material.
- **Relay is untrusted** for confidentiality and integrity; trusted only for availability/pairing.
- **Week 4 identity seeds** can use the native OS keyring (`keyring://account`) or authenticated encrypted files (scrypt + AES-256-GCM; POSIX mode 0600).
- **Web UI is local-only** — loopback bind, Host check, per-instance token, Content-Security-Policy.
- **Safety numbers must be compared out of band** (phone/in person) and then pinned.
- **Week 3 room admission** uses per-user credentials and explicit creator/invitee room membership; non-loopback binding requires TLS.

## Identity, relay and recovery controls

- Week 4 identity seeds use the native OS keyring (`keyring://account`) where available, or authenticated encrypted files (scrypt + AES-256-GCM). For file identities, set `QSECURE_IDENTITY_PASSWORD` from a password manager or secret injector; see `week4/KEY_MANAGEMENT.md`.
- Use `python week4/terminal.py --identity keyring://alice` for native OS storage, or
  `QSECURE_IDENTITY_PASSWORD` for encrypted-file identities. Inspect/rotate with
  `python week4/identity.py show-fingerprint --identity keyring://alice` and
  `python week4/identity.py rotate --identity keyring://alice`; peers must re-verify out of band.
- Week 3 room admission uses unique per-user credentials, explicit room creation and a named
  invitee allowlist, with global/per-IP caps. Structured JSON audit events omit credentials,
  room names and ciphertext. Revocation currently requires removing/replacing a digest and
  restarting the relay; there is no automated expiry API. Non-loopback binding requires TLS.
- Week 4 channel keys evolve every 100 messages using a one-way HKDF chain. This is not PCS:
  a compromised current key exposes future epochs and Python cannot guarantee erasure.
  Follow `week4/INCIDENT_RECOVERY.md` for the manual incident response procedure.

## Environment and deployment posture

- Supported CI runtimes are Python 3.11 and 3.13 on Ubuntu, plus the stable Rust toolchain and the `wasm32-unknown-unknown` target. The native OS keyring backend must be available and configured on the operator's host; CI mocks keyring behavior and does not certify macOS Keychain, Windows Credential Locker, or Linux Secret Service integration.
- Keep relays and the web UI bound to loopback unless a separately reviewed deployment terminates TLS and enforces network access controls. Week 4's local web server adds frame, MIME-sniffing, cross-origin resource and permissions-policy headers. Week 3 requires TLS certificate/key configuration for non-loopback binds; Week 4 relay is loopback-only and does not provide user authentication.
- Treat credentials, identity seeds, pin files, audit logs, SBOMs, and scan reports according to their sensitivity. Week 3 audit logs contain source IP and authenticated username but never credentials, room names or ciphertext. Never place bearer credentials in shell history, CI logs, source control, or issue attachments. Rotate credentials after suspected exposure.
- Use an isolated virtual environment for each Python module, install only its declared requirements, and run the documented tests before changes are promoted. Dependency audit and SBOM output are evidence for a specific commit, not a guarantee of safety.
- Review Windows NTFS ACLs and Linux/macOS keyring unlock policies on actual deployment hosts. The repository cannot enforce host-level ACLs or keyring configuration remotely.

## Operational credential revocation

Week 3 credentials are bearer secrets. To revoke a user, remove their username/digest from the protected `DATHEON_RELAY_USERS` registry and restart the relay; this terminates active relay sessions. To rotate, generate a new high-entropy credential, update its SHA-256 digest in the registry, securely deliver the new credential to that user, and restart the relay. This is an operator-managed process, not an online expiry or revocation API. Protect the registry and audit logs with host-level access controls and retention policies.

## Continuous integration

GitHub Actions runs on every push and pull request:
- **Rust**: `cargo test --release`, `cargo clippy --release -- -D warnings`, WASM build
- **Python (3.11 & 3.13)**: Week 2 pytest, Week 3 relay + e2e tests, Week 4 security + network tests
- **Security scanner**: URL/IP/secret scan with JSON, HTML, and PDF reports; fails CI on CRITICAL/HIGH risk
- **Supply chain**: third-party actions pinned to full commit SHAs, Python/Rust dependency
  audits, and a CycloneDX SBOM uploaded as a 30-day workflow artifact (generated in Python 3.13 job)
- **ACVP regression**: pinned NIST ACVP source provenance and exact ML-KEM-512/768/1024 test-case matrix;
  this is regression evidence, not NIST validation or independent cryptographic certification

## Documentation

| Document | Contents |
|----------|----------|
| `ARCHITECTURE.md` | System architecture, module map, data flow, trust boundaries |
| `SECURITY_ARCHITECTURE.md` | Threat model, cryptographic controls, fail-closed behavior |
| `ARCHITECTURE_DIAGRAMS.md` | Mermaid diagrams: module overview, handshake sequence, trust boundaries, ratchet state machine, deployment topology |
| `SECURITY_COMPLIANCE.md` | Cryptographic compliance, control assessment, gap analysis vs GDPR/CCPA/ISO 27001/SOC 2, risk register |
| `SYSTEM_HARDENING.md` | Network, filesystem, process, cryptographic, configuration hardening with implementation checklist |
| `IT_AUDIT.md` | Audit findings (critical/high/medium/low), control testing results, recommendations, audit opinion |
| `GRC.md` | Governance structure, risk management process, compliance framework, policy framework, incident management, change management |
| `SECURITY.md` | Security policy, supported versions, vulnerability reporting |
| `SECURITY_ASSESSMENT_SCOPE.md` | Independent cryptographic and penetration-test scope (not commissioned) |
| `Week1/tests/ACVP-PROVENANCE.md` | Pinned NIST ACVP vector provenance and regression coverage |
| `Week1/INDEPENDENT_VALIDATION.md` | Independent ML-KEM validation plan and deployment gate |
| `week4/KEY_MANAGEMENT.md` | OS keyring, encrypted identity storage, rotation and backups |
| `week4/INCIDENT_RECOVERY.md` | Compromise response and manual identity recovery procedure |
| `AGENTS.md` | Agent guidance: test commands, conventions, sensitive files |
| Each week folder | Its own `README.md` and `REVIEW.md` |

## Requirements

- Rust (Week1)
- Python 3.9+ (weeks 2–4), with `cryptography==51.0.1` for ML-KEM/ML-DSA
- Node 20+ (Week1 WASM demo)
- reportlab, jinja2, yara, requests (security scanner)

## Sensitive files — never commit

- `*.key` — unencrypted identity seed files
- `*.pin` — peer pin files
- `.env` — environment secrets
- `Week1/target/` — build artifacts
- `__pycache__/`, `.pytest_cache/` — Python cache
- `security_reports/` — generated scan reports

## License & scope

MIT License. Learning project only — not audited, not for production use. An independent cryptographic review and penetration test remain mandatory before deployment; no external assessment has been commissioned or completed.


## Production-security follow-up

Week 3 now supports optional expiry timestamps in the protected credential registry,
SIGHUP-driven reload on POSIX, immediate disconnection of changed or removed
credentials, and a five-second expiry sweeper. On Windows, restart the service
after editing the registry. See week3/README.md.

Week 4's demonstration relay refuses non-loopback binds because it has no TLS or
user authentication. Use the authenticated Week 3 relay over TLS for remote access.

CI includes bounded Week 3 connection-exhaustion testing and native OS keyring
smoke tests on Windows, macOS and Linux. These are integration and smoke tests,
not production capacity certification or a substitute for checking the operator's
actual desktop keychain.

The tagged-release workflow generates a source archive and CycloneDX SBOM and
creates GitHub artifact provenance attestations for both. Push a v* tag to trigger it.

Relay JSON audit events are written to stdout. The sample systemd unit forwards
them to journald; configure the approved collector to forward over mutually
authenticated TLS. See ops/README.md.

**Still mandatory before production:** independent ML-KEM cross-implementation
validation, independent cryptographic review, and an authorized external
penetration test remain NOT PERFORMED / NOT COMMISSIONED. The 240 NIST ACVP
regression cases and project-authored CI do not satisfy those independent gates.
