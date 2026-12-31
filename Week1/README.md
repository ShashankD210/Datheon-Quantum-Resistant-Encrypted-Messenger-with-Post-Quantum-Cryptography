# ML-KEM (FIPS 203) in Rust and WebAssembly

Learning project. Not audited. Do not use it to protect real data.

## Background

ML-KEM (formerly CRYSTALS-Kyber) is a key-encapsulation mechanism designed to
resist quantum attacks. Its security rests on Module Learning With Errors.

1. Alice runs KeyGen, keeps the decapsulation key, sends the encapsulation key.
2. Bob runs Encaps, getting a ciphertext and a 32-byte shared secret.
3. Alice runs Decaps on the ciphertext and gets the same secret.

| Set         | Encaps key | Decaps key | Ciphertext (bytes) |
|-------------|-----------:|-----------:|-------------------:|
| ML-KEM-512  |        800 |       1632 |                768 |
| ML-KEM-768  |       1184 |       2400 |               1088 |
| ML-KEM-1024 |       1568 |       3168 |               1568 |

## Layout (suggested reading order)

- `src/field.rs`, `src/ntt.rs`: arithmetic mod 3329 and the NTT
- `src/encode.rs`, `src/sample.rs`: compression, hashing, sampling
- `src/pke.rs`: inner public-key encryption
- `src/kem.rs`: input checks, implicit rejection, public API
- `src/wasm.rs`, `web/demo.mjs`: WebAssembly interface and Node demo
- `src/tests.rs`: NIST vectors and local tests

## Run

Needs Rust, Python 3 and Node 20+.

    python3 tests/fetch_vectors.py      # NIST ACVP vectors, pinned commit
    cargo test --release -- --nocapture

    rustup target add wasm32-unknown-unknown
    cargo build --release --target wasm32-unknown-unknown
    node web/demo.mjs
