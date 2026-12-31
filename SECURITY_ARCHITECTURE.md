# Security architecture

Status: experimental, unaudited. To report a problem, see [SECURITY.md](../SECURITY.md).

## Trust boundaries
| Party | Trusted for |
|---|---|
| Your device, OS and binary | Everything. A compromised device is out of scope. |
| Peer's device | Keeping messages they receive |
| Relay | Delivery only, never content |
| Network | Nothing |
| Out-of-band channel | Exchanging IDs and safety numbers honestly |

## Local web interface
It listens on 127.0.0.1 only and requires a random token from the link printed at start-up.
Messages are inserted as text, never HTML. Anyone who gets the link while the client runs, or
malware or a browser extension that can read the page, can read and send messages.

## Cryptography
| Purpose | Mechanism |
|---|---|
| Handshake | X25519 + ML-KEM-768, combined with HKDF-SHA256 over the public values |
| Identity and login | Ed25519, strict verification, separate context labels |
| Ratchet | X25519, HKDF-SHA256, HMAC-SHA256 chains |
| Messages | AES-256-GCM, one key per message, IDs and header authenticated |
| Key file | Argon2id (library defaults), AES-256-GCM |
| Safety number | SHA-256 of both identity keys, 30 digits |

## Key lifetimes
| Key | Lifetime |
|---|---|
| Ed25519 identity | Until the key file is deleted |
| X25519 and ML-KEM prekey | Replaced when the client starts and it is 7 days old or more |
| Root and chain keys | One session, replaced as it advances |
| Message key | One message; kept for up to 500 skipped messages |

## Threats
| Threat | Protection | Remaining risk |
|---|---|---|
| Relay reads messages | End-to-end encryption | Sees IDs, timing and sizes |
| Relay swaps a bundle | ID match and signature | A wrong ID obtained out of band |
| Stranger starts a chat with a listener | Listener must accept; ID and safety number are shown | A stranger can occupy the request prompt |
| Record now, decrypt with a quantum computer later | ML-KEM secret feeds the root key | Ratchet steps are classical only |
| Quantum forgery of identities | None | Ed25519 is not post-quantum |
| Tampering or replay within a session | AEAD and message counters | Messages can still be dropped or delayed |
| Replay of an old INIT | Prekey rotation, listener consent | Possible while that prekey is current; no one-time prekeys |
| Network attacker | Content is encrypted and authenticated | No TLS: metadata visible, frames can be injected or dropped after login |
| Stolen key file | Password encryption | Weak passwords can be guessed offline |
| Flooding the relay | Frame, rate, queue, user, total and per-IP connection limits | An attacker with many addresses can still exhaust it |

## Forward secrecy: the remaining gap
The messages an initiator sends before receiving the first reply depend only on the recipient's
prekey. Someone who recorded them and later obtains that prekey (from the key file and password,
or from memory) can read them. Rotation limits this to sessions made with the current prekey.
Deleted keys may still be recoverable from disk or backups. A stolen identity key also allows
impersonation until users move to a new identity.

## Hardening order
1. TLS to the relay (behind a proxy, the per-IP limit must use the real client address)
2. One-time prekeys
3. Remember verified peers and warn on unknown ones
4. Saved sessions and working offline delivery
5. Fuzz parsers, then independent review
6. Post-quantum ratchet

## Verified so far
Tests for agreement, tampering, replay, reordering, impersonation, the key file and prekey rotation,
relay forwarding and queueing, and the web token; NIST ML-KEM-768 vectors including key checks.
`cargo audit`, `clippy` and `rustfmt` pass at the time of writing.
Not covered: relay abuse and limits, fuzzing, side-channel analysis.
