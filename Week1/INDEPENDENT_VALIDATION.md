# Independent ML-KEM validation plan

## Current status

`NOT INDEPENDENTLY VALIDATED`

The Rust ML-KEM implementation has regression tests against 240 pinned NIST
ACVP cases across ML-KEM-512, ML-KEM-768 and ML-KEM-1024. These tests are
valuable conformance evidence but do not constitute NIST validation,
certification, an independent implementation comparison, or a security audit.

## Required independent validation

A qualified assessor who did not author this implementation should:

1. Reproduce the current ACVP test set from its pinned upstream source and
   independently verify the provenance and completeness of the test categories.
2. Run the same deterministic key-generation, encapsulation and decapsulation
   inputs against this implementation and a separately maintained,
   independently implemented FIPS 203 ML-KEM implementation.
3. Compare public keys, private keys, ciphertexts and shared secrets byte for
   byte for all three parameter sets, including invalid-key and malformed
   ciphertext behavior and implicit rejection.
4. Test edge cases for coefficient encoding, compression/decompression,
   sampling, NTT arithmetic, key validation and length checks.
5. Review constant-time behavior, secret-dependent branches and memory
   lifetime/zeroization in Rust and in compiled release/WASM artifacts.
6. Fuzz parsers and public APIs; run sanitizers and architecture-specific tests
   where practical.
7. Record implementation/version/build provenance, exact test inputs, output
   hashes, failures, toolchain versions and reproducible commands.

## Acceptance criteria

- All applicable NIST ACVP tests pass from a clean, reproducible build.
- Cross-implementation deterministic outputs agree for the supported FIPS 203
  parameter sets.
- Invalid inputs produce behavior consistent with FIPS 203 and the independent
  implementation's documented API contract.
- No unresolved critical/high cryptographic correctness or memory-safety
  findings remain.
- A signed assessor report records methods, versions, evidence, limitations and
  retest results.

## Deployment gate

Do not use this custom implementation to protect real data until the independent
assessment is complete, findings are remediated, and retesting is documented.
A green repository CI run is not a substitute for this gate.


## Current implementation status

No second-party ML-KEM implementation is invoked by project CI, and no
cross-implementation equivalence result is claimed. This must be completed by
an independent assessor using a separately maintained implementation and signed
evidence. The current NIST ACVP regression set alone is insufficient.


## Candidate independent implementation for interop planning (2027-01-01)

RustCrypto's `ml-kem` crate is a separately maintained pure-Rust FIPS 203
implementation and can be evaluated as one candidate for reproducible
cross-implementation tests. Its current crate documentation explicitly states
that it has not been independently audited. Therefore a successful byte-level
interop test against it would provide useful differential evidence, but would
not be a substitute for an independent assessor, a constant-time review, or
formal validation. Pin the exact crate release and review its advisories,
feature set and API before adding it to a security-critical dependency graph.

The implementation's CI has not yet added this second implementation. No
cross-provider result is claimed. A qualified assessor must select and approve
the independent implementation and run the full three-parameter-set test plan
above.
