# ML-KEM ACVP validation evidence

The Week 1 test suite consumes the NIST ACVP ML-KEM internal-projection JSON
fixtures from the immutable upstream ACVP-Server Git commit:

- Repository: https://github.com/usnistgov/ACVP-Server
- Pinned commit: `3adf0837732eab0f801b387692b2db2166687208`
- Inputs:
  - `gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json`
  - `gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json`

`fetch_vectors.py` downloads only from that pinned commit and rejects a changed,
missing, or incomplete matrix. The expected matrix contains 240 cases: 25 key
generation and 25 encapsulation cases for each of ML-KEM-512/768/1024, plus 10
decapsulation, 10 encapsulation-key-check, and 10 decapsulation-key-check cases
for each parameter set. Rust tests assert the exact distribution.

Run from `Week1/`:

```sh
python3 tests/fetch_vectors.py
cargo test --release
```

These are strong conformance regression tests against the selected NIST ACVP
projection. They are not a NIST certificate, CAVP/ACVP validation, independent
implementation comparison, side-channel assessment, or substitute for an
external cryptographic review. Reviewers should verify vector provenance and
independently reproduce the test run.
