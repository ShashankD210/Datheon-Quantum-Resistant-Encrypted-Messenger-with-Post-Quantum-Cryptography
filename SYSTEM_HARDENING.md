# Datheon — System Hardening

## 1. Executive Summary

This document defines system hardening requirements and implementation guidance for the
Datheon encrypted messenger. Hardening reduces the attack surface and strengthens
defense-in-depth across all four modules. **This is a learning project — not for production use.**

## 2. Network Hardening

### 2.1 Relay Binding (week4/relay.py)

**Current:** Binds to `127.0.0.1` only (good).

**Hardening requirements:**
- Maintain `127.0.0.1` binding; never change to `0.0.0.0`
- Add connection rate limiting
- Add maximum concurrent connection limit
- Add idle connection timeout
- Add connection source IP logging (for audit)

### 2.2 Web Server Binding (week4/web.py)

**Current:** Binds to `127.0.0.1` only (good).

**Hardening requirements:**
- Maintain `127.0.0.1` binding
- Add `X-Frame-Options: DENY` header
- Add `Strict-Transport-Security` (if ever deployed with TLS)
- Reduce `Cache-Control` to `no-store, no-cache, must-revalidate`
- Add `Permissions-Policy` header

### 2.3 WebSocket Relay (week3/server.py)

**Current:** Week 3 enforces a 64 KiB frame limit, per-client rate limiting, a room cap, join timeout, unique per-user bearer credentials, explicit create/join actions, and creator-selected invitee membership. The server stores SHA-256 credential digests; credentials remain bearer secrets. Global and per-source-IP connection caps apply. Non-loopback binding requires configured TLS. Week 4 enforces a 64 KiB stream-reader limit, per-client rate limiting, a configurable concurrent-connection cap, and expiry for unpaired clients; Week 4 relay does not authenticate users.

**Remaining hardening requirements:**
- Add credential expiry/revocation lifecycle and protected credential provisioning for Week 3; the current digest allowlist requires an operator-managed update/restart.
- Add structured connection and abuse-event logging without recording ciphertext, bearer credentials, or unnecessary identifying metadata.
- Test load and resource exhaustion under concurrent clients. Do not trust client-supplied forwarded-IP headers; any proxy-aware deployment needs an explicit trusted-proxy boundary.

## 3. File System Hardening

### 3.1 Identity Key Files (.key)

**Current:** Week 4 identity seed files use scrypt-derived AES-256-GCM authenticated encryption, atomic replacement, and POSIX mode 0600. Legacy plaintext seeds are migrated on successful load.

**Residual requirements:**
- Protect the passphrase through an approved secret manager; environment variables can be exposed to privileged local processes.
- Back up encrypted identity files separately and test restoration; losing the passphrase without backup is unrecoverable.
- On Windows, protect the containing directory with a user-only NTFS ACL; `chmod` is not an ACL substitute.
- Review parent-directory ownership and permissions before storing identity material.
- Back up identity files securely; losing one changes the user's identity and peer pin relationships.

### 3.2 Pin Files (.pin)

**Current:** Pin files are treated as sensitive local integrity state and file operations use restrictive POSIX permissions where supported; verify the current implementation and host ACLs before deployment. Pin contents are identity fingerprints, not private keys, but tampering can undermine peer verification.

**Remaining requirements:**
- Verify file and parent-directory permissions on supported operating systems.
- Protect the containing directory with a user-only NTFS ACL on Windows.

### 3.3 Source Code and Configuration

- Ensure `.env` files are never committed (already in .gitignore)
- Ensure `*.key` and `*.pin` files are never committed (already in .gitignore)
- Ensure `Week1/target/` build artifacts are never committed (already in .gitignore)
- Ensure `__pycache__/` and `.pytest_cache/` are never committed (already in .gitignore)

## 4. Process Hardening

### 4.1 Memory Protection

**Week1 (Rust):** Uses `zeroize::Zeroizing` for secrets (good).

**week2-week4 (Python):** Python cannot reliably erase keys from memory.

**Hardening requirements:**
- Document Python memory limitation prominently
- Minimize key lifetime in memory
- Derive keys ephemerally where possible
- Zero out bytearrays after use where feasible
- Consider using `secrets` module instead of `os.urandom` where appropriate

### 4.2 Thread Safety

**Current:** Sessions use `threading.Lock()` to prevent concurrent key reuse (good).

**Hardening requirements:**
- Audit all shared state for race conditions
- Ensure lock is held for entire critical section
- Document lock ordering to prevent deadlocks
- Add lock timeout to prevent indefinite blocking

### 4.3 Error Handling

**Current:** Fail-closed on verification errors (good).

**Hardening requirements:**
- Never expose stack traces to users (web.py already suppresses logs)
- Return generic error messages to clients
- Log detailed errors server-side only
- Ensure all exception paths close sessions securely

## 5. Input Validation Hardening

### 5.1 Web API (week4/web.py)

**Current:** Validates JSON, content length (32KB), content type.

**Hardening requirements:**
- Add request rate limiting per token
- Add maximum requests per session
- Validate all JSON field types strictly
- Reject requests with unexpected fields
- Add `Content-Length: 0` rejection for POST endpoints expecting body
- Add request timeout

### 5.2 Handshake Messages (week4/qcrypto.py)

**Current:** Validates signatures, key lengths, ciphertext lengths.

**Hardening requirements:**
- Validate all base64-decoded lengths before use
- Reject malformed JSON immediately
- Validate identity key format before use
- Add maximum handshake message size

### 5.3 Terminal Input (week4/terminal.py)

**Current:** Strips control characters (good), 2000 char limit (good).

**Hardening requirements:**
- Add maximum input length enforcement at read time
- Sanitize all user input before logging
- Prevent command injection in displayed text
- Add escape sequence filtering (already done via unicodedata)

## 6. Cryptographic Hardening

### 6.1 Key Management

**Hardening requirements:**
- Add key rotation within sessions (periodic re-keying)
- Implement key expiration after N messages
- Add secure key deletion when session ends
- Separate encryption keys from signing keys (already done)
- Use domain separation for all key derivations (already done via SUITE)

### 6.2 Random Number Generation

**Week1:** Uses `getrandom` on non-WASM (good).

**Python:** Uses `cryptography` library's `generate()` (good).

**Hardening requirements:**
- Document RNG source for each module
- Add RNG health check (startup self-test)
- Fall back securely if RNG fails
- Never reuse random nonces

### 6.3 Protocol Hardening

**Hardening requirements:**
- Add protocol version negotiation
- Add handshake timeout
- Add maximum handshake attempts
- Add connection binding to prevent session hijacking
- Add key confirmation messages

## 7. Configuration Hardening

### 7.1 Environment Variables

- No `.env` files allowed in repository (already in .gitignore)
- Document required environment variables separately
- Never log environment variable values
- Use secure defaults for all configuration

### 7.2 Command-Line Arguments

- `--identity` and `--pin` accept file paths (validate paths)
- `--host` defaults to `127.0.0.1` (enforce localhost)
- `--port` validate range (1-65535)
- `--web-port` validate range (1-65535)

## 8. Container/Deployment Hardening

### 8.1 Runtime Constraints

If containerized:
- Run as non-root user
- Read-only root filesystem where possible
- Drop all Linux capabilities
- Set memory and CPU limits
- No privilege escalation

### 8.2 Network Constraints

- No outbound network access required (all communication is local)
- No inbound ports exposed beyond localhost
- DNS resolution not required

## 9. Monitoring and Logging Hardening

### 9.1 Security Logging

**Current:** Basic event logging in session.py (in-memory only).

**Hardening requirements:**
- Add structured JSON audit logs
- Log all authentication events (success/failure)
- Log all verification events (safety number match/mismatch)
- Log all session state changes
- Log all errors with context (no secrets)
- Rotate log files to prevent disk exhaustion

### 9.2 Log Integrity

- Write logs to append-only file
- Include timestamps in UTC
- Include process ID and session ID
- Hash log entries for tamper detection
- Retain logs per data retention policy

## 10. Hardening Checklist

### Pre-Deployment
- [x] Enforce POSIX 0600 on encrypted identity files and reject symlinks where supported
- [ ] Independently verify pin-file and parent-directory permissions on every supported OS
- [x] Encrypt Week 4 identity seeds with scrypt + AES-256-GCM
- [ ] Protect identity and pin directories with user-only ACLs on Windows
- [ ] Store the identity passphrase in an approved secret manager
- [ ] Verify relay binds to 127.0.0.1 only
- [ ] Verify web server binds to 127.0.0.1 only
- [ ] Verify no secrets in source code or git history
- [ ] Verify all dependencies are pinned
- [ ] Verify rate limiting is configured
- [ ] Verify session timeout is configured
- [ ] Verify fail-closed behavior on all error paths

### Runtime
- [ ] Monitor for unexpected connections
- [ ] Review audit logs regularly
- [ ] Monitor dependency vulnerability advisories
- [ ] Test tamper detection (--tamper flag)
- [ ] Verify safety number comparison works
- [ ] Verify pin file mismatch closes session

### Maintenance
- [ ] Rotate identity keys periodically
- [ ] Update dependencies when security patches available
- [ ] Review and update hardening measures quarterly
- [ ] Conduct annual security assessment

## 11. Implementation Priority

| Priority | Item | Module | Effort |
|----------|------|--------|--------|
| Critical | Enforce 0600 on .key files cross-platform | week4/qcrypto.py | Low |
| Critical | Add rate limiting, waiting-client expiry, and concurrent connection cap to week4 relay | week4/relay.py | Implemented |
| Critical | Add session idle timeout | week4/session.py | Low |
| High | Add structured audit logging | week4/session.py | Medium |
| High | Add key rotation within sessions | week4/qcrypto.py | High |
| High | Add X-Frame-Options header | week4/web.py | Low |
| Medium | Add per-IP connection limits and authenticated room admission | week3/server.py | Medium |
| Medium | Add connection timeout | week3/server.py | Low |
| Medium | Add RNG health check | Week1/src/kem.rs | Medium |
| Low | Add FIPS self-test | Week1 | High |


## 12. Implemented dependency controls

- [x] Add weekly Dependabot checks for pip, Cargo, and GitHub Actions.
- [x] Run `pip-audit` against each Python requirements file in CI.
- [x] Run `cargo audit` against `Week1/Cargo.lock` in CI.
- [x] Pin third-party GitHub Actions to full commit SHAs.
- [ ] Generate an SBOM and sign release artifacts after a release process exists.
- [ ] Review audit findings and update vulnerable dependencies; an audit job passing is not a substitute for cryptographic review.


## 13. Newly implemented controls

- [x] Encrypted Week 4 identity file storage, legacy migration, passphrase failure handling, and explicit rotation command.
- [x] Week 3 per-user bearer credential admission, creator/invitee room membership, and global/per-IP connection limits.
- [x] Exact 240-case NIST ACVP matrix assertions for all three ML-KEM parameter sets.
- [x] Pinned third-party GitHub Actions by full commit SHA.
- [x] CycloneDX 1.5 SBOM generation and artifact upload.
- [ ] Commission and complete independent cryptographic review and penetration testing.


## 14. Environment review and open deployment gates

- CI currently validates Python 3.11/3.13 and stable Rust/WASM on Ubuntu. It does not validate native keyring integration on macOS, Windows, or Linux desktop sessions; add OS-specific integration runners before claiming cross-platform keyring support is validated.
- Week 4 relay remains unauthenticated. Keep it loopback-only; do not expose it to a network or treat its room pairing as user authentication.
- Week 3 bearer credentials have no automated expiry/revocation service. Provision them out of band, restrict access to the server configuration, and rotate by replacing the allowlist and restarting the relay.
- The current CI SBOM is generated from the Python 3.13 job and Cargo.lock. Preserve the artifact with the tested commit identity; do not treat an SBOM as a vulnerability-free attestation.
- No external cryptographic review, penetration test, cross-implementation ML-KEM validation, or production deployment qualification has been completed. These remain release-blocking gates.
