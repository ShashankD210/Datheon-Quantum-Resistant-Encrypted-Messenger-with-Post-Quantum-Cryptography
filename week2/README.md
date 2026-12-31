# Week 2: Hybrid Double Ratchet with AES-256-GCM

## Run
    pip install -r requirements.txt
    python -m pytest -q

Needs a `cryptography` release with ML-KEM support (tested with 51.0.1, Python 3.13).

## Use
    import os
    from ratchet import KeyPair, Session

    sk = os.urandom(32)          # in practice: output of an authenticated handshake
    bob = KeyPair.generate()     # public halves must reach Alice authentically
    alice = Session.initiator(sk, *bob.public)
    bobs = Session.responder(sk, bob)

    header, ct = alice.encrypt(b"hello")
    print(bobs.decrypt(header, ct))

## Design
| Part | Choice |
|---|---|
| Ratchet step | X25519 and ML-KEM-768 secrets, combined with HKDF-SHA256 |
| Per-message key | HMAC-SHA256 chain, then HKDF for AES key and nonce |
| Transcript | Public keys and KEM ciphertext are bound into the root key |
| Encryption | AES-256-GCM, one key per message |
| Integrity | Header and caller's associated data are authenticated |
| Failures | `RatchetError`; session state is left unchanged |
| Threads | Each session is locked; copying and pickling are blocked |

## Limits
- Not audited. Do not use in production.
- No handshake or identity verification; without them an attacker can sit in the middle.
- Headers are 2,313 bytes per message. Signal's SPQR spreads post-quantum data across messages to reduce this.
- Headers are not encrypted, so keys and counters are visible.
- Python cannot reliably erase old keys from memory.
- State is in memory only. Saving it to disk needs protection against rollback.
- Skipped-message keys weaken forward secrecy for those messages until used or evicted.

See `REVIEW.md` for the errors found, what still needs work and recommendations.
