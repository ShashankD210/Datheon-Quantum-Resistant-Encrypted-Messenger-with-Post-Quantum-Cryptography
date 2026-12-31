# Datheon — System Architecture

A four-module, post-quantum encrypted messenger. Week 1 builds the ML-KEM primitive in Rust/WASM; Week 2 builds a hybrid double ratchet in Python; Week 3 adds a zero-knowledge WebSocket relay; Week 4 combines them into QSecure — a verified end-to-end chat client with relay, safety numbers, and BB84 demonstration.

## 1. Module map

| Module | Language | Role | Entry points |
|--------|----------|------|--------------|
| Week1 | Rust + WASM | ML-KEM (FIPS 203) key encapsulation primitive | `src/lib.rs`, `web/demo.mjs` |
| week2 | Python | Hybrid double ratchet (X25519 + ML-KEM-768) | `ratchet.py` |
| week3 | Python | Zero-knowledge WebSocket relay | `server.py`, `client.py` |
| week4 | Python + HTML/JS | QSecure chat: handshake, session, relay client, terminal + web UI | `qcrypto.py`, `session.py`, `relay.py`, `terminal.py`, `web.py`, `index.html`, `bb84.py` |

### Week1 — ML-KEM primitive (FIPS 203)
- `field.rs` — arithmetic mod 3329
- `ntt.rs` — number-theoretic transform
- `encode.rs` / `sample.rs` — compression, hashing, sampling
- `pke.rs` — inner public-key encryption (ML-KEM-512/768/1024 params)
- `kem.rs` — FIPS 203 input checks, implicit rejection, public API (`keygen`, `encaps`, `decaps`)
- `wasm.rs` / `web/demo.mjs` — WebAssembly bindings and Node demo
- `tests.rs` — NIST ACVP vectors

### Week2 — Hybrid double ratchet
- `ratchet.py` — `Session`, `Header`, `KeyPair`, `RatchetError`
  - X25519 Diffie-Hellman + ML-KEM-768 encapsulation combined via HKDF-SHA256
  - Per-message chain key → per-message AES-256-GCM key/nonce
  - Strict sequence numbers, skipped-message cache with caps
  - Thread-locked session; pickling/copying blocked to prevent key/nonce reuse

### Week3 — WebSocket relay
- `server.py` — pairs two clients per room, forwards binary frames, never reads payloads
- `client.py` — joins a room, swaps X25519 public keys, derives per-direction AES-256-GCM keys
- `test_relay.py` / `test_e2e.py` — relay and end-to-end tests

### Week4 — QSecure chat (integration)
- `qcrypto.py` — hybrid handshake (X25519 + ML-KEM-768) signed with ML-DSA-65; AES-256-GCM channel; strict sequence numbers; safety numbers
- `session.py` — TCP session to relay, initiator/responder state machine, pin-file identity persistence, fail-closed on verification error
- `relay.py` — untrusted asyncio relay; pairs clients two at a time; forwards ciphertext only; optional `--tamper` byte-flip demo
- `terminal.py` — CLI client (`/verify`, `/status`, `/bb84`, `/eve`, `/quit`), control-character stripping
- `web.py` — local HTTP web client (loopback bind, Host check, X-Token, CSP); browser only renders, keys stay in-process
- `index.html` — browser UI
- `bb84.py` — classical BB84 simulation (QBER measurement; does not protect chat)

## 2. Component diagram (text)

```
  User A (terminal/web)          Relay                    User B (terminal/web)
  qcrypto + session                 |                         qcrypto + session
        |                           |                               |
        | 1. hello (signed)         |                               |
        |--------------------------->                               |
        |                           | 2. relay (opaque JSON frames) |
        |<---------------------------                               |
        | 3. reply (signed)         |                               |
        |--------------------------->                               |
        | 4. finish -> channel      |                               |
        |                           |                               |
        |  AES-256-GCM frames       |<------ ciphertext only ------>|
        |  (seq + GCM tag)          |                               |
  Safety number compared out of band, then pinned in .pin file
```

## 3. Data flow

1. **Handshake** — initiator sends `hello` (identity, X25519 pub, ML-KEM pub, ML-DSA signature); responder verifies signature, encapsulates ML-KEM, returns `reply` (own identity/X/KEM ct, signature); initiator decapsulates and both derive send/recv AES-256-GCM keys via HKDF over `(ML-KEM secret || X25519 secret)` bound to transcript.
2. **Messaging** — each direction uses an independent AES-256-GCM key; nonce = 12-byte big-endian sequence number; associated data includes header; strict in-order sequence enforcement rejects replay/reordering.
3. **Relay** — reads JSON lines, forwards to paired peer, never holds keys, never decrypts; optional tamper mode flips a ciphertext byte to demonstrate GCM detection.
4. **Verification** — users compare safety numbers out of band; match is recorded and pinned to a `.pin` file keyed by peer identity fingerprint.

## 4. Trust boundaries

- **Clients hold all keys** — relay never sees plaintext or private key material.
- **Relay is untrusted** for confidentiality and integrity; trusted only for availability and pairing.
- **Identity files are unencrypted** on disk (0600 on Unix); protection is file-perimeter, not encryption-at-rest.
- **Web UI is local-only** — `127.0.0.1`, Host header check, per-instance random token, CSP; browser never handles keys.

## 5. Known limitations (learning project)

- Not audited; do not use to protect real data.
- No centralized identity/PKI; safety numbers must be compared out of band.
- Identity seeds saved unencrypted; no key rotation within a session.
- Relay has no authentication, rate limiting, or idle timeout.
- Python cannot reliably erase keys from memory; state is in-memory only.
- BB84 is a classical simulation and supplies no key material to the chat.
