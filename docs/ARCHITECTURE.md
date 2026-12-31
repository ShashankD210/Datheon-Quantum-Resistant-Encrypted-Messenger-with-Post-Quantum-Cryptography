# Architecture

Status: experimental prototype, unaudited.

## Components
```mermaid
flowchart LR
    subgraph A[Alice's device]
        CA[msg client] --> KA[(identity.key)]
    end
    subgraph B[Bob's device]
        CB[msg client] --> KB[(identity.key)]
    end
    CA <-- "ws:// ciphertext" --> R[relay]
    CB <-- "ws:// ciphertext" --> R
    R --> M[(in-memory bundles and queues)]
```

| Module | Responsibility |
|---|---|
| `src/lib.rs` | X25519 + ML-KEM-768 key establishment |
| `src/session.rs` | Identity, signed prekey, Double Ratchet, safety number |
| `src/keystore.rs` | Encrypted identity file |
| `src/relay.rs` | Login, bundle directory, forwarding, limits |
| `src/bin/msg.rs` | Terminal client |
| `src/bin/relay.rs` | Relay entry point |
| `src/web.rs`, `src/web.html` | Loopback web interface; no cryptography in the browser |

## Session flow
```mermaid
sequenceDiagram
    participant A as Alice
    participant R as Relay
    participant B as Bob
    B->>R: log in (signed challenge), publish bundle
    Note over A,B: Bob gives Alice his ID outside the app
    A->>R: log in, publish bundle, request Bob's ID
    R->>A: Bob's bundle
    A->>A: check ID and prekey signature
    A->>R: INIT (identity, X25519 key, ML-KEM ciphertext, signature)
    A->>R: first ratchet message
    R->>B: INIT, then message
    B->>B: verify signature, derive key, ask to accept
    Note over A,B: Both compare safety numbers
    B->>R: reply (new ratchet key)
    R->>A: reply
```

## Wire format
Binary WebSocket frames. Lengths are in bytes.

| Direction | Frame |
|---|---|
| Relay to client, on connect | challenge (32) |
| Client to relay, login | ID (32), signature (64) |
| Publish | `0x01`, bundle (1312) |
| Get bundle | `0x02`, ID (32) |
| Send | `0x03`, recipient (32), payload |
| Bundle reply | `0x82`, ID (32), bundle (empty if unknown) |
| Delivery | `0x83`, sender (32), payload |

A payload is `0x01` + INIT (1216) or `0x02` + ratchet message. A ratchet message is
ratchet public key (32), previous chain length (4), message number (4), then ciphertext and tag.

## State
| Data | Location | Survives restart |
|---|---|---|
| Identity key | Encrypted file | Yes |
| Prekey | Encrypted file | Yes, until 7 days old |
| Ratchet session | Client memory | No |
| Bundles and offline queue | Relay memory | No |

## Design limits
- One relay, no federation or database
- One peer per client process, one device per identity
- The web interface controls a local client; it is not a hosted web app
