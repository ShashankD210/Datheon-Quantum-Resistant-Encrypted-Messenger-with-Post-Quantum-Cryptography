# Datheon — Agent Guidance

Post-quantum encrypted messenger with four weekly modules. This file guides AI agents working on the repo.

## Module layout

| Module | Language | Purpose |
|--------|----------|---------|
| `Week1/` | Rust + WASM | ML-KEM (FIPS 203) KEM primitive |
| `week2/` | Python | Hybrid double ratchet (X25519 + ML-KEM-768) |
| `week3/` | Python | User-authenticated WebSocket relay with per-user credentials |
| `week4/` | Python + HTML/JS | QSecure chat client (handshake, session, relay, UI) |

## How to run tests

**Week 1 (Rust):**
```
cd Week1
cargo test --release
cargo clippy --release -- -D warnings
```

**Week 2 (Python):**
```
cd week2
pip install -r requirements.txt
python -m pytest -q
```

**Week 3 (Python):**
```
cd week3
pip install -r requirements.txt
python test_relay.py
python test_e2e.py   # stop any running server first
```

**Week 4 (Python):**
```
cd week4
pip install -r requirements.txt
python -m unittest test_security.py -v
python -m unittest test_network.py -v
```

## Conventions

- **No comments in code** unless explicitly requested (project rule).
- Learning project: not audited, not for production. All modules state this in their README.
- Python deps are pinned per-module in each `requirements.txt`.
- Week 3 and week4 use different relay implementations (websockets vs raw asyncio TCP) — do not unify without discussion.
- Week 4 `web.py` binds to `127.0.0.1` only; never change to `0.0.0.0`.

## Sensitive files — never commit

- `*.key` — unencrypted identity seed files
- `*.pin` — peer pin files
- `.env` — environment secrets
- `Week1/target/` — build artifacts

## Documentation

- `ARCHITECTURE.md` — system architecture
- `SECURITY_ARCHITECTURE.md` — threat model and controls
- `README.md` — project overview and usage
- Each week folder has its own `README.md` and `REVIEW.md`
