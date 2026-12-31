# Datheon — Security & Compliance Analysis

## 1. Executive Summary

This document provides a comprehensive security and compliance analysis of the Datheon
Quantum-Resistant Encrypted Messenger. The system is a four-module, post-quantum
encrypted messenger built around ML-KEM (FIPS 203), X25519, ML-DSA-65 (FIPS 204), and
AES-256-GCM. **This is a learning project — not security audited, not for production use.**

## 2. Scope

| Module | Language | Components Analyzed |
|--------|----------|---------------------|
| Week1 | Rust + WASM | ML-KEM primitive, field arithmetic, NTT, encoding, sampling, PKE, KEM, WASM bindings |
| week2 | Python | Hybrid double ratchet, session management, key derivation |
| week3 | Python | WebSocket relay server, client handshake, encryption channel |
| week4 | Python + HTML/JS | QSecure chat: hybrid handshake, session, relay client, terminal + web UI |

## 3. Cryptographic Compliance

| Algorithm | Standard | FIPS Status | Usage in Datheon |
|-----------|----------|-------------|------------------|
| ML-KEM-768 | FIPS 203 | Approved (PQ) | Key encapsulation |
| X25519 | RFC 7748 | Approved (Classical) | Ephemeral Diffie-Hellman |
| ML-DSA-65 | FIPS 204 | Approved (PQ) | Digital signatures |
| AES-256-GCM | NIST SP 800-38D | Approved | Symmetric encryption |
| HKDF-SHA256 | RFC 5869 | Approved | Key derivation |
| HMAC-SHA256 | RFC 2104 | Approved | Message key derivation |
| SHA-256 / SHA3 | FIPS 180-4 / FIPS 202 | Approved | Hashing |

**Hybrid construction compliance:** The system uses a hybrid approach where both classical
(X25519) and post-quantum (ML-KEM-768) components must be broken to compromise session keys.
This aligns with NIST recommendations for transitional PQ cryptography.

## 4. Security Controls Assessment

### 4.1 Access Control

| Control | Implementation Status | Gap | Remediation |
|---------|----------------------|-----|-------------|
| Identity authentication | ML-DSA-65 signatures on handshake | No centralized PKI | Safety numbers compared out of band |
| Peer verification | Safety numbers + .pin file pinning | No automated verification | User must manually verify |
| Session authorization | Fail-closed on any verification error | No RBAC, no roles | Not applicable (P2P) |
| Key file access | 0600 on Unix (via os.open) | No enforcement on Windows | Add explicit chmod wrapper |

### 4.2 Cryptographic Controls

| Control | Implementation Status | Gap | Remediation |
|---------|----------------------|-----|-------------|
| Key encapsulation | ML-KEM-768 (FIPS 203) | None | — |
| Digital signatures | ML-DSA-65 (FIPS 204) | None | — |
| Symmetric encryption | AES-256-GCM | Nonce = sequence number (never reused) | — |
| Key derivation | HKDF-SHA256 | — | — |
| Domain separation | SUITE constant in AAD | — | — |
| Replay protection | Strict sequence numbers | Per-session only | — |
| Forward secrecy | Ratchet step on new DH + KEM exchange | No key rotation within session | Add periodic re-keying |

### 4.3 Network Security

| Control | Implementation Status | Gap | Remediation |
|---------|----------------------|-----|-------------|
| Transport encryption | AES-256-GCM (application layer) | Relay is TCP, not TLS | Add TLS (wss://) for production |
| Network binding | 127.0.0.1 only (web.py, relay.py) | — | — |
| Host header validation | web.py Host check | — | — |
| Token-based access | web.py X-Token | — | — |
| Rate limiting | week3 server.py has rate limiting | week4 relay.py has none | Add rate limiting to week4 relay |
| Connection limits | week3 MAX_ROOMS=1000 | week4 relay.py none | Add connection caps |
| Input size limits | week4: 32KB POST, 2000 char msg | — | — |

### 4.4 Data Protection

| Control | Implementation Status | Gap | Remediation |
|---------|----------------------|-----|-------------|
| Key storage | Unencrypted .key files | No encryption at rest | Add passphrase-derived encryption |
| Key file permissions | 0600 on Unix | Not enforced on Windows | Cross-platform chmod |
| Memory protection | zeroize in Rust (Week1) | Python cannot reliably erase keys | Document limitation |
| Session state | In-memory only | No disk persistence | Document limitation |
| Identity seeds | Unencrypted on disk | File perimeter only | Encrypt at rest |

### 4.5 Audit and Monitoring

| Control | Implementation Status | Gap | Remediation |
|---------|----------------------|-----|-------------|
| Security logging | Basic event logging in session.py | No structured audit logs | Add structured audit logging |
| Tamper detection | GCM tags + --tamper demo | — | — |
| Fail-closed behavior | Yes (any error closes session) | — | — |
| Session termination | On disconnect or verification failure | No idle timeout | Add session timeout |
| Compromise detection | Safety number mismatch | — | — |

## 5. Compliance Gap Analysis

### 5.1 Regulatory Frameworks

| Framework | Applicability | Status | Gaps |
|-----------|--------------|--------|------|
| NIST FIPS 140-3 | Cryptographic module | Partial | Module not validated |
| NIST FIPS 203 (ML-KEM) | PQ KEM | Implemented | Not formally validated |
| NIST FIPS 204 (ML-DSA) | PQ Signatures | Implemented | Not formally validated |
| GDPR | Data protection | Partial | No data retention policy, no right to erasure |
| CCPA | Consumer privacy | Partial | No privacy controls |
| ISO 27001 | Information security | Not assessed | No ISMS in place |
| SOC 2 | Service controls | Not assessed | No audit trail |

### 5.2 Identified Compliance Gaps

1. **No formal cryptographic module validation** — The ML-KEM implementation in Week1 is self-written and not FIPS 140-3 validated.
2. **No data retention policy** — Session state is in-memory only; no policy for key file retention.
3. **No privacy controls** — No mechanism for users to request data deletion.
4. **No access control policy** — No formal definition of who can access key material.
5. **No incident response plan** — No defined procedure for compromise detection and response.
6. **No change management** — No formal process for code changes and security review.
7. **No vulnerability management** — No process for tracking and patching dependencies.

## 6. Risk Register

| ID | Risk | Likelihood | Impact | Risk Level | Mitigation |
|----|------|------------|--------|------------|------------|
| R1 | Identity key file stolen | Medium | High | High | Encrypt .key files at rest |
| R2 | Man-in-the-middle attack | Medium | High | High | Out-of-band safety number comparison |
| R3 | Relay compromise | High | Medium | High | End-to-end encryption (relay never sees keys) |
| R4 | Replay attack | Low | Medium | Medium | Strict sequence numbers |
| R5 | Key logging/memory scraping | Medium | Medium | Medium | Document Python memory limitation |
| R6 | Denial of service | High | Low | Medium | Add rate limiting and connection caps |
| R7 | Dependency vulnerability | Medium | Medium | Medium | Pin dependencies, monitor CVEs |
| R8 | No audit trail | Medium | Medium | Medium | Add structured audit logging |
| R9 | No key rotation | Low | High | Medium | Add periodic re-keying |
| R10 | Unencrypted key at rest | Medium | High | High | Encrypt .key files |

## 7. Recommendations (Priority Order)

### Critical (Immediate)
1. Encrypt identity key files (.key) with a passphrase-derived key
2. Add structured audit logging for all security events
3. Add rate limiting and connection caps to week4 relay.py
4. Add session idle timeout
5. Enforce 0600 permissions on .key files cross-platform

### High (Short-term)
6. Add periodic key rotation within sessions
7. Implement vulnerability scanning for dependencies
8. Document data retention and deletion policy
9. Add TLS to relay for production deployment
10. Add connection authentication to relay

### Medium (Medium-term)
11. Formalize change management with security review
12. Implement incident response procedure
13. Add privacy controls for GDPR/CCPA compliance
14. Conduct third-party security assessment

### Low (Long-term)
15. Pursue FIPS 140-3 validation for cryptographic module
16. Implement ISO 27001 ISMS
17. Achieve SOC 2 compliance

## 8. Compliance Statement

Datheon is a **learning project**. It is **not security audited** and **must not be used**
to protect real data. All cryptographic implementations are self-written and have not
undergone formal validation. Users must understand and accept these limitations before use.
