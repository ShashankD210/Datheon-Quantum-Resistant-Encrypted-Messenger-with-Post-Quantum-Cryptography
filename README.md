# datheon

Prototype end-to-end encrypted messenger with a hybrid post-quantum handshake, written in Rust.

> **Experimental and unaudited. Do not use it to protect real secrets.**

## What it does
- Hybrid key exchange: X25519 + ML-KEM-768 (FIPS 203)
- Signed prekey, Ed25519 identities and safety numbers
- Double Ratchet with AES-256-GCM
- WebSocket relay that only forwards ciphertext
- Terminal client and local web interface, with password-encrypted identity keys
- `/inspect` (or **Security check** in the browser) shows the safety number, algorithms and ratchet position

## Quick start
Needs Rust 1.91 or newer. Use three terminals:

```sh
cargo run --bin relay
KEYFILE=bob.key cargo run --bin msg -- listen
KEYFILE=alice.key cargo run --bin msg -- chat <ID printed by listen>
```

For the web interface, add `--web` and open the printed link (use a different `WEB_PORT` for each client):

```sh
KEYFILE=bob.key WEB_PORT=8081 cargo run --bin msg -- --web listen
```

In PowerShell, set the key file with `$env:KEYFILE="bob.key"` first.

Press Ctrl+C to stop a web client. The relay disconnects a client that sends more than 20 frames a second, so avoid pasting many lines at once.

Choose a password of at least 12 characters. Compare safety numbers over another channel before trusting a chat. Start the listener first; it is asked to accept each request.

If you used an earlier build, its key file still works; the prekey is replaced on first load.

## Layout
| Path | Contents |
|---|---|
| `src/lib.rs` | Hybrid key exchange |
| `src/session.rs` | Identities and ratchet |
| `src/keystore.rs` | Encrypted key file |
| `src/relay.rs` | Relay server |
| `src/web.rs`, `src/web.html` | Local web interface |
| `src/bin/` | `relay` and `msg` programs |
| `tests/` | NIST ML-KEM-768 vectors and relay test |

See [architecture](docs/ARCHITECTURE.md), [security architecture](docs/SECURITY_ARCHITECTURE.md) and [the plan](PLAN.md). To report a problem, see [SECURITY.md](SECURITY.md).

## License
MIT

## Milestones
| Week | Requirement | Where | Status |
|---|---|---|---|
| 1 | ML-KEM (FIPS 203) key exchange in Rust | `src/lib.rs` | Done, hybrid with X25519 |
| 2 | Double ratchet, AES-256-GCM, forward secrecy | `src/session.rs` | Done; see the forward secrecy limit in the security architecture |
| 3 | Asynchronous WebSocket relay that cannot read payloads | `src/relay.rs` | Done; offline delivery is limited, metadata is visible |
| 4 | Terminal and web interface with security verification | `src/bin/msg.rs`, `src/web.rs` | Done; inspection shows state, it is not a quantum security test |
