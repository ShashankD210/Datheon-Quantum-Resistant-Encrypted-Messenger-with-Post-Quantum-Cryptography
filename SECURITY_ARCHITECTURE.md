# Datheon — Security Architecture

Threat model, cryptographic suite, controls, and trust boundaries for QSecure. Learning project — not audited; do not use to protect real data.

## 1. Cryptographic suite

| Purpose | Algorithm | Standard / Reference |
|---------|-----------|----------------------|
| Key encapsulation (PQ) | ML-KEM-768 | FIPS 203 (Module-LWE) |
| Ephemeral DH (classical) | X25519 | RFC 7748 |
| Digital signatures (PQ) | ML-DSA-65 | FIPS 204 (Module-LWE/LWR) |
| Symmetric encryption | AES-256-GCM | NIST SP 800-38D |
| Key derivation | HKDF-SHA256 | RFC 5869 |
| Message-key derivation | HMAC-SHA256 | RFC 2104 |
| Hash | SHA-256 / SHA3 | FIPS 180-4 / FIPS 202 |
| Suite identifier | `qsecure-v1\|X25519+ML-KEM-768\|ML-DSA-65\|AES-256-GCM` | domain separation |

Hybrid construction: `shared = KEM_secret || DH_secret`, then `HKDF(transcript, shared)` → send/recv keys. Hybrid means breaking either the classical or the PQ component is insufficient to recover session keys.

## 2. Handshake (qcrypto.py)

1. **Initiator `hello`** — sends `{id, x, kem, sig}` where `sig = ML-DSA-65(identity, H("hello" || id || x || kem))`.
2. **Responder `respond`** — verifies initiator signature over `hello` transcript; encapsulates to initiator's ML-KEM key; signs `H("reply" || hello || self_id || self_x || ct)`; returns `{id, x, ct, sig}`.
3. **Initiator `finish`** — verifies responder signature; decapsulates ML-KEM ciphertext; derives bidirectional AES-256-GCM channels.

Both directions are bound to the full transcript so any alteration of identities, ephemeral keys, or KEM ciphertext invalidates signatures/keys.

## 3. Channel (qcrypto.py.Channel)

- One AES-256-GCM key per direction.
- Nonce = 12-byte big-endian message sequence number (never reused).
- Associated data = `SUITE` (domain separation).
- Strict in-order sequence numbers; any replay, drop, or reorder raises `ValueError` and fails closed.
- GCM tag provides integrity + authenticity; any tampering raises `InvalidTag`.

## 4. Ratchet (week2/ratchet.py)

- Root key evolves each ratchet step via `_kdf_root(root, dh_ss, kem_ss, transcript)`.
- Chain key → per-message key via HMAC-SHA256 chain; message key split into AES key + nonce via HKDF.
- Each message carries X25519 ratchet public key + ML-KEM ciphertext + sequence numbers in an authenticated header.
- Skipped-message cache bounded (`MAX_SKIP=1000`, `MAX_STORED=2000`) to bound memory and forward-secrecy exposure.
- Session is thread-locked; copy/pickle blocked (`__reduce__` raises) to prevent key/nonce reuse across copies.

## 5. Threat model and controls

| Threat | Control | Residual risk |
|--------|---------|---------------|
| Relay/network reads messages | End-to-end AES-256-GCM; relay forwards ciphertext only | Metadata (IP, room, timing, size) visible to relay |
| Record-now-decrypt-later (harvest now, decrypt later) | Hybrid ML-KEM-768 + X25519 | Break of both ML-KEM and X25519 required |
| Handshake/message tampering | ML-DSA-65 signatures + GCM tags | None (cryptographic) |
| Replay / reordering | Strict per-direction sequence numbers | None within session |
| Man-in-the-middle | Safety numbers compared out of band; pinned peer identity in `.pin` | Relies on user performing out-of-band comparison |
| Other local pages calling web client | Loopback bind, Host header check, per-instance random token, CSP | DNS rebinding mitigated by Host check |
| Script / escape-code injection from peer | `textContent` rendering, CSP, control-character filtering | None (defense applied) |
| Key exfiltration from memory | Zeroize in Rust (Week1); thread-locked sessions; no pickling | Python cannot reliably erase keys; in-memory state only |
| Rollback of saved session state | State in-memory only; no disk persistence of session keys | No persistent session restore |

## 6. Trust boundaries

| Boundary | Trusted for | Not trusted for |
|----------|-------------|-----------------|
| Client | Key generation, signing, encryption, safety-number comparison | — |
| Relay | Availability, pairing two clients, forwarding frames | Confidentiality, integrity, authentication (never sees keys/plaintext) |
| Identity file (`.key`) | Persisting signing identity across runs in scrypt-derived AES-256-GCM encrypted form; POSIX mode 0600; symlinks rejected where supported | Passphrase management and host compromise remain risks; Windows directory ACLs must be secured by the operator |
| Pin file (`.pin`) | Remembering verified peer identity | Detecting a genuinely rotated peer key |
| Web UI / browser | Rendering only | Handling keys (keys stay in the Python process) |

## 7. Identity and verification

- Each client generates (or loads) an ML-DSA-65 identity key; fingerprint = `SHA-256("identity" || identity_bytes)`.
- Safety number = first 32 hex chars of `SHA-256("safety" || min(id_a,id_b) || max(id_a,id_b))`, grouped in 4-char blocks.
- Users compare safety numbers out of band (phone/in person). A match sets `verified = true` and writes the peer fingerprint to the `.pin` file.
- On later runs, a mismatched pinned fingerprint closes the session (`COMPROMISED`).

## 8. Fail-closed behavior

- Any signature verification failure → `InvalidSignature` → session closed.
- Any GCM tag failure → `InvalidTag` → `RatchetError` / `ValueError` → session closed.
- Any sequence mismatch → `ValueError` → session closed.
- Any unexpected frame → `ValueError` → session closed.
- Relay tamper demo (`--tamper`) flips a ciphertext byte → receiver detects `InvalidTag` and shows `COMPROMISED`.

## 9. Channel key evolution and incident recovery

Week 4 derives a new directional AES-GCM key from the current directional key
using HKDF after every 100 messages. Sequence numbers determine update
boundaries, so both peers advance at the same point. This is a one-way
symmetric key chain, not a full DH/KEM ratchet: it cannot recover from
compromise of the current key, and Python does not guarantee erasure of old
key bytes. Do not claim post-compromise security.

The manual incident response procedure is documented in
`week4/INCIDENT_RECOVERY.md`: terminate sessions, remediate endpoints,
revoke relay credentials, replace compromised identities, notify peers out of
band, and re-pin only after independent fingerprint verification.

## 10. Security limitations (learning project)

- Not audited; do not use in production.
- No centralized PKI / certificate transparency; safety numbers are the only authentication.
- Week 4 supports native OS keyring storage (macOS Keychain, Windows Credential Locker, Linux Secret Service) via `keyring://account`, failing closed on unsupported backends; authenticated encrypted files remain available as fallback.
- No authenticated fresh-entropy DH/KEM ratchet or automatic post-compromise security; see the periodic symmetric key evolution and manual incident recovery procedure.
- Week 4 relay applies per-client rate limiting, a concurrent connection cap, and waiting-client idle expiry, but remains unauthenticated. Week 3 uses unique per-user bearer credentials and explicit room creator/invitee membership, caps connections globally and per source IP, and applies per-client rate limits. Non-loopback binds require TLS. A malicious relay can still deny service and observe metadata.
- Session state is in-memory only; no encrypted disk persistence.
- Python cannot guarantee memory erasure of key material.
- BB84 is a classical simulation; it produces no key material for the chat.
- Header metadata (public keys, KEM ciphertext, sequence numbers) is not encrypted.


## 10. Dependency and key-file hardening

- Identity and peer-pin files must be regular files; symlinks are rejected where the operating system exposes `O_NOFOLLOW`.
- POSIX identity and pin files are restricted to mode `0600`; identity seed contents are encrypted with scrypt-derived AES-256-GCM. Peer pins remain non-secret fingerprints.
- Windows users must place identity and pin files in a directory protected by a user-only NTFS ACL; Python `chmod` is not an equivalent ACL control.
- CI runs `pip-audit` against the Python requirement files and `cargo audit` against the Week 1 lockfile. Dependabot checks Python, Cargo, and GitHub Actions dependencies weekly.
- Dependency audit results are point-in-time advisory checks, not proof that the cryptographic implementation or protocol is secure.


## 11. Additional hardening and residual risks

- Week 4 identity seeds can be stored in a native OS keyring or in scrypt/AES-GCM encrypted files. OS keyring unlock policy and host compromise remain trusted dependencies.
- Identity rotation is explicit and invalidates peer pins. Peers must authenticate the new fingerprint out of band. The manual recovery procedure is in `week4/INCIDENT_RECOVERY.md`.
- Week 3 room admission uses unique per-user high-entropy credentials, explicit room creation and a named invitee allowlist. The relay stores SHA-256 digests and requires TLS for non-loopback binding. Credentials remain bearer secrets and the relay remains untrusted.
- Week 3 limits active connections globally and per source IP. Behind a proxy, the WebSocket server sees the proxy address unless a trusted proxy-aware design is implemented; do not trust client-supplied forwarding headers.
- NIST ACVP vector coverage is pinned to an upstream commit and asserts 240 expected cases. This is not certification or independent cryptographic review.
- The independent assessment scope is documented in `SECURITY_ASSESSMENT_SCOPE.md`; no external assessment has been commissioned or performed.
- CI pins third-party actions to full commit SHAs and generates a CycloneDX SBOM artifact from the installed Python environment and Cargo.lock.
