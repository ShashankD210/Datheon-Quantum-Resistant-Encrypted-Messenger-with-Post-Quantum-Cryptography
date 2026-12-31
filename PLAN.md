# Post-quantum messenger: threat model and plan

Status: experimental and unaudited.

## Threat model
Protect against:
- A relay or network observer reading or altering messages
- Recording traffic now and decrypting it with a quantum computer later
- Theft of current keys exposing past messages (partial: see docs/SECURITY_ARCHITECTURE.md)

Needs identity keys and safety-number comparison (built; only works if users compare them):
- A man-in-the-middle swapping public keys

Out of scope:
- A compromised device
- Hiding metadata (who talks to whom, when, message sizes)
- Quantum attacks on authentication (identity signatures stay classical)

## Plan
| Week | Build | Done when |
|---|---|---|
| 1 | Hybrid X25519 + ML-KEM-768 | Both sides agree; bad input rejected; official ML-KEM vectors pass |
| 2 | Identity keys, signed prekeys, symmetric ratchet, then double ratchet; AES-256-GCM | Tampered, replayed and reordered messages handled |
| 3 | Blind WebSocket relay with offline queue | Size and rate limits; relay never holds plaintext or keys |
| 4 | Terminal client | Shows algorithms, safety number and ratchet step |
| 4 | Local web interface | Same chat and security check in a browser |
| Stretch | In-browser WebAssembly client, post-quantum ratchet | |

## Built so far
Weeks 1 to 4 are implemented as a prototype.

Run, in three terminals:

    cargo run --bin relay
    cargo run --bin msg -- listen
    cargo run --bin msg -- chat <ID printed by listen>

Known gaps:
- Chat sessions are not saved, so restarting starts a new session
- Offline delivery is limited and not tested end to end: the listener must have connected since the relay started, and a first message held across a prekey change is rejected
- No one-time prekeys, so a first message can be replayed while its prekey is current
- A running client does not rotate its prekey until restarted
- No TLS on the relay connection
- Relay state is in memory; identities are free to create
- One chat per client; if the peer restarts or you are declined, the other side is not told, so restart both
- Pasting more than 20 lines a second disconnects the client
- The initial signature means a sender cannot deny having started a session
- No fuzzing, side-channel analysis or independent review
