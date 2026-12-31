# Datheon — Quantum-Resistant Encrypted Messenger

Post-quantum cryptography learning project: an end-to-end encrypted messenger built around
ML-KEM (FIPS 203), X25519, ML-DSA-65 (FIPS 204), and AES-256-GCM. Organized as four weekly
modules, from the KEM primitive up to a verified chat client.

> **Warning:** This is a learning project. It is **not security audited** and must not be used
> to protect real data.

## Repository layout

| Module | Language | Role |
|--------|----------|------|
| `Week1/` | Rust + WebAssembly | ML-KEM (FIPS 203) key-encapsulation primitive |
| `week2/` | Python | Hybrid double ratchet (X25519 + ML-KEM-768) |
| `week3/` | Python | Zero-knowledge WebSocket relay |
| `week4/` | Python + HTML/JS | QSecure chat: hybrid handshake, session, relay client, terminal + web UI |

### Week 1 — ML-KEM primitive (Rust/WASM)
Implements ML-KEM-512/768/1024 (FIPS 203): field arithmetic mod 3329, NTT, encoding/sampling,
inner PKE, KEM with input checks and implicit rejection, plus WASM bindings and a Node demo.
NIST ACVP test vectors are fetched and validated.

    cd Week1
    python3 tests/fetch_vectors.py   # NIST vectors, pinned commit
    cargo test --release -- --nocapture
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
    python client.py myroom   # terminals 2 & 3

### Week 4 — QSecure chat (Python + web UI)
Full integrated messenger: ML-KEM-768 + X25519 hybrid handshake signed with ML-DSA-65;
AES-256-GCM channels with strict sequence numbers; safety numbers compared out of band and
pinned to a `.pin` file; classical BB84 demonstration; terminal and local web clients.

    cd week4
    pip install -r requirements.txt
    python -m unittest -v            # security tests
    python relay.py                  # terminal 1
    python web.py                    # terminal 2 (open the printed link)
    python terminal.py               # terminal 3

Compare safety numbers, then press "Numbers match" (or `/verify`). Later runs recognize the
pinned peer automatically.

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
- **Identity seeds are stored unencrypted** on disk (0600 on Unix only).
- **Web UI is local-only** — loopback bind, Host check, per-instance token, Content-Security-Policy.
- **Safety numbers must be compared out of band** (phone/in person) and then pinned.

## Documentation

- `ARCHITECTURE.md` — system architecture, module map, data flow, trust boundaries.
- `SECURITY_ARCHITECTURE.md` — threat model, cryptographic controls, fail-closed behavior.
- Each week folder contains its own `README.md` and `REVIEW.md`.

## Requirements

- Rust (Week1)
- Python 3.9+ (weeks 2–4), with `cryptography` ≥ 51.0.1 for ML-KEM/ML-DSA
- Node 20+ (Week1 WASM demo)

## License & scope

Learning project only — not audited, not for production use.
