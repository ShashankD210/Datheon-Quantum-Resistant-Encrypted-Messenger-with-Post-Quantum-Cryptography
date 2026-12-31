# Datheon — Architecture Diagrams

Mermaid diagrams for the system and security architecture. View in any Mermaid-compatible renderer (GitHub, VS Code, etc.).

## 1. High-level module overview

```mermaid
flowchart TD
    subgraph Week1["Week 1 — ML-KEM Primitive (Rust/WASM)"]
        direction TB
        W1K[KEM: keygen/encaps/decaps<br/>FIPS 203 ML-KEM-512/768/1024]
        W1P[PKE: inner public-key encryption]
        W1N[NTT: number-theoretic transform<br/>mod 3329]
        W1F[Field: arithmetic mod Q]
        W1E[Encode: compression, hashing, sampling]
        W1W[WASM: web bindings<br/>web/demo.mjs]
        W1T[Tests: NIST ACVP vectors]
        W1K --- W1P --- W1N --- W1F --- W1E
        W1W -.-> W1K
        W1T -.-> W1K
    end

    subgraph Week2["Week 2 — Hybrid Double Ratchet (Python)"]
        direction TB
        W2S[Session: initiator/responder]
        W2H[Header: X25519 + ML-KEM ct + seq]
        W2R[Root key chain: HKDF-SHA256]
        W2C[Chain key: per-message AES-256-GCM]
        W2E[Errors: RatchetError, fail closed]
        W2S --- W2H --- W2R --- W2C --- W2E
    end

    subgraph Week3["Week 3 — WebSocket Relay (Python)"]
        direction TB
        W3S[Server: pairs clients per room]
        W3C[Client: X25519 swap,<br/>AES-256-GCM channel]
        W3TR[test_relay.py]
        W3TE[test_e2e.py]
        W3S <--> W3C
        W3TR -.-> W3S
        W3TE -.-> W3S
    end

    subgraph Week4["Week 4 — QSecure Chat (Python + Web UI)"]
        direction TB
        W4Q[qcrypto.py: ML-KEM-768 + X25519<br/>handshake, ML-DSA-65 signatures]
        W4Se[session.py: TCP session to relay,<br/>pin-file identity]
        W4R[relay.py: asyncio relay,<br/>ciphertext only]
        W4T[terminal.py: CLI client]
        W4W[web.py: local HTTP web client<br/>127.0.0.1 only]
        W4I[index.html: browser UI]
        W4B[bb84.py: classical BB84 simulation]
        W4Q --- W4Se --- W4R
        W4T --- W4Se
        W4W --- W4Se
        W4W --- W4I
        W4B -.-> W4T
        W4B -.-> W4W
    end

    Week1 -.-> |PQ primitive| Week2
    Week2 -.-> |ratchet keys| Week4
    Week3 -.-> |relay fabric| Week4
```

## 2. QSecure handshake sequence (Week 4)

```mermaid
sequenceDiagram
    participant A as Alice (initiator)
    participant R as Relay
    participant B as Bob (responder)

    A->>R: connect, wait for role
    R->>A: role: initiator
    A->>A: generate ML-DSA-65 identity, X25519, ML-KEM-768
    A->>R: hello {id, x, kem, sig}
    R->>B: forward hello (opaque JSON)
    B->>B: verify Alice's ML-DSA signature<br/>over hello transcript
    B->>B: encapsulate to Alice's ML-KEM key<br/>derive send/recv AES-256-GCM keys
    B->>R: reply {id, x, ct, sig}
    R->>A: forward reply (opaque JSON)
    A->>A: verify Bob's ML-DSA signature<br/>decapsulate ML-KEM ciphertext<br/>derive channel keys
    A->>A: channel ready

    note over A,B: Safety numbers compared out of band<br/>then pinned to .pin file

    A->>R: msg {seq, ct} (AES-256-GCM)
    R->>B: forward msg (ciphertext only)
    B->>B: decrypt, verify GCM tag + sequence
    B->>R: msg {seq, ct}
    R->>A: forward msg (ciphertext only)
```

## 3. Component interaction diagram

```mermaid
flowchart LR
    subgraph Client_A["Client A (terminal/web)"]
        QA[qcrypto.py<br/>Handshake]
        SA[session.py<br/>Session]
        TA[terminal.py / web.py]
        QA --> SA
        SA --> TA
    end

    subgraph Relay["Relay (untrusted)"]
        RA[relay.py<br/>asyncio TCP server]
    end

    subgraph Client_B["Client B (terminal/web)"]
        QB[qcrypto.py<br/>Handshake]
        SB[session.py<br/>Session]
        TB[terminal.py / web.py]
        QB --> SB
        SB --> TB
    end

    Client_A <-->|JSON frames<br/>ciphertext only| Relay
    Relay <-->|JSON frames<br/>ciphertext only| Client_B

    style Relay fill:#f96,stroke:#333
```

## 4. Trust boundary diagram

```mermaid
flowchart TD
    subgraph Trusted["Trusted boundary — client process"]
        K[Keys: ML-DSA-65 identity,<br/>X25519 ephemeral, ML-KEM-768,<br/>AES-256-GCM session keys]
        HS[Handshake: signed,<br/>transcript-bound]
        CH[Channel: AES-256-GCM,<br/>strict sequence numbers]
        SN[Safety number: compared<br/>out of band, pinned]
    end

    subgraph Untrusted["Untrusted boundary — relay / network"]
        RF[Relay: forwards opaque frames,<br/>never holds keys or plaintext]
        MD[Metadata visible: IP, room,<br/>timing, message sizes]
    end

    subgraph Disk["Disk (unencrypted)"]
        IK[.key: ML-DSA-65 identity seed<br/>0600 on Unix only]
        PK[.pin: peer identity fingerprint]
    end

    Trusted -->|JSON frames| RF
    RF -->|JSON frames| Trusted
    Trusted -->|read/write| IK
    Trusted -->|read/write| PK
    Trusted -.->|out of band comparison| SN

    style Trusted fill:#8f8,stroke:#333
    style Untrusted fill:#f88,stroke:#333
    style Disk fill:#ff9,stroke:#333
```

## 5. Week 1 ML-KEM internal structure

```mermaid
flowchart TD
    subgraph API["Public API (lib.rs)"]
        KG[keygen] & ENC[encaps] & DEC[decaps]
    end

    subgraph KEM["kem.rs — FIPS 203 input checks"]
        EKC[check encapsulation key]
        DKC[check decapsulation key]
        IR[implicit rejection<br/>constant-time]
    end

    subgraph PKE["pke.rs — inner encryption"]
        PKG[PKE keygen]
        PE[PKE encrypt]
        PD[PKE decrypt]
    end

    subgraph Math["Math primitives"]
        NTT[NTT / inv NTT]
        FL[Field arithmetic mod 3329]
        EN[Encode / decode]
        SP[Sample: G, H, J, PRNG]
    end

    API --> KEM
    KEM --> PKE
    PKE --> Math
```

## 6. Week 2 ratchet state machine

```mermaid
stateDiagram-v2
    [*] --> InitRoot
    InitRoot --> SendChain: new send chain<br/>(X25519 + ML-KEM encaps)
    SendChain --> SendChain: encrypt message<br/>(chain key → message key)
    SendChain --> RatchetStep: receive new header<br/>(peer DH + KEM ct)
    RatchetStep --> RecvChain: new receive chain
    RatchetStep --> SendChain: new send chain<br/>(own fresh key pair)
    RecvChain --> RecvChain: decrypt message<br/>(strict sequence check)
    RecvChain --> Skipped: out-of-order message<br/>(bounded cache)
    Skipped --> RecvChain: delayed message arrives
    SendChain --> [*]: session closed
    RecvChain --> [*]: session closed
```

## 7. Deployment / run topology

```mermaid
flowchart TB
    subgraph Dev["Developer machine"]
        W1[Week 1: cargo test<br/>cargo clippy<br/>cargo build --target wasm32]
        W2[Week 2: pip install<br/>python -m pytest]
        W3[Week 3: pip install<br/>python test_relay.py<br/>python test_e2e.py]
        W4[Week 4: pip install<br/>python relay.py<br/>python web.py<br/>python terminal.py]
    end

    subgraph CI["GitHub Actions CI"]
        C1[Python 3.11 / 3.13<br/>Week 2, 3, 4 tests]
        C2[Rust stable<br/>Week 1 tests + clippy]
    end

    Dev --> CI
```

## How to render

- **GitHub**: These Mermaid blocks render natively in this `.md` file.
- **VS Code**: Install the "Markdown Preview Mermaid Support" extension.
- **CLI**: Use `mmdc` (mermaid-cli) to convert to SVG/PNG:
  ```bash
  npx -p @mermaid-js/mermaid-cli mmdc -i ARCHITECTURE_DIAGRAMS.md -o diagram.svg
  ```
