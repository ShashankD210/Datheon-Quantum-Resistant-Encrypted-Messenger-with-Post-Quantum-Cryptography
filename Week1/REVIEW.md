# Review and recommendations

## Fixed in this version
1. `keygen_internal` and `encaps_internal` were public. FIPS 203 says these
   should not be exposed to applications, since a reused or weak input breaks
   security. They are now crate-private.
2. Secrets were never erased. Main seeds, messages and noise vectors are now
   zeroized. This is partial: some intermediates and hash states remain.
3. The test-vector script followed a moving branch. It is now pinned.
4. The WebAssembly buffer kept `m` and `dk` after use. They are now wiped.
5. Added tests: compression against exact division for every input, NTT round
   trip, more tampering cases, wrong lengths.
6. Removed an unused matrix parameter and fixed a Clippy warning.

The earlier text said "key exchange" as the task card does. Precisely, ML-KEM is
key encapsulation: one side generates the key pair, the other produces the
ciphertext and secret.

## Still open
- No audit. Constant-time behaviour not verified on compiled code or measured.
- ML-KEM alone does not authenticate anyone, so it does not stop a
  man-in-the-middle.
- Do not use the 32-byte secret without a protocol-defined key derivation and
  authenticated encryption.
- WebAssembly covers ML-KEM-768 only; no browser page.
- NIST's FIPS 203 page has a planning note (17 November 2025) about a correction
  in a future revision. Check its errata spreadsheet; it was not reviewed here.

## Recommendations (in order)
1. For real use, choose a maintained library and run `cargo audit`. Avoid the
   unmaintained `pqcrypto-mlkem` and `pqc_kyber` crates.
2. Default to ML-KEM-768.
3. In protocols, prefer a standard hybrid such as X25519MLKEM768.
4. Add Wycheproof ML-KEM vectors for more invalid-input coverage.
5. Add fuzzing (`cargo fuzz`) on `decaps` and timing tests (dudect).
6. Add CI running tests, Clippy and the WebAssembly build.
