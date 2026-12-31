# ML-KEM independent interoperability and validation protocol

**Status: NOT RUN.** This defines acceptance criteria; it is not a NIST validation certificate or independent test report.

## Scope

Validate Week 1 ML-KEM-512, ML-KEM-768 and ML-KEM-1024 against applicable NIST FIPS 203 requirements and errata, official NIST ACVP test material, and at least one independently maintained implementation with a distinct codebase and maintainer. Two wrappers over the same underlying code do not count as independent implementations.

## Required matrix

| Test family | Parameters | Acceptance |
|---|---|---|
| Key generation | 512/768/1024 | Encodings and lengths conform; deterministic vectors reproduce |
| Encapsulation | 512/768/1024 | Both providers derive identical shared secrets for compatible keys |
| Decapsulation | 512/768/1024 | Cross-provider ciphertexts decapsulate to matching secrets |
| Invalid ciphertext | 512/768/1024 | FIPS 203 implicit rejection behavior; no secret-dependent error oracle |
| Encoding | 512/768/1024 | Canonical lengths, malformed encodings and boundaries tested |
| Arithmetic/sampling | 512/768/1024 | Independent review of NTT, reductions, sampling and bounds |
| Fuzzing | 512/768/1024 | Reproducible corpus; crashes and sanitizer findings triaged |
| Side channels | All | Timing/cache/power claims explicitly scoped; no unsupported constant-time assertion |

## Execution protocol

- Pin repository commit, independent provider version/commit, compiler/toolchain and OS.
- Preserve vector source, upstream commit, license and SHA-256 digest.
- Run official vectors and cross-provider tests in a clean environment.
- Retain logs and minimal reproducers as immutable artifacts; redact secrets.
- Run negative, malformed-input, fuzzing and boundary tests.
- Have the independent reviewer inspect custom arithmetic, encoding, sampling and constant-time-sensitive code.
- Record every mismatch as a finding; do not silently normalize differing outputs.

## Completion criteria

All parameter sets pass the vector and cross-provider matrix; discrepancies are resolved; an independent reviewer signs the report; artifacts are reproducible. Any certification claim must separately cite the relevant NIST validation record. Passing this repository suite alone is not certification.

## Evidence record

- Repository commit:
- NIST source/version/digest:
- Independent implementation/version/commit:
- Test environment:
- Test report/artifact URL:
- Findings and remediation PRs:
- Independent reviewer / organization:
- Signed approval date:
- Status: NOT RUN / NOT COMMISSIONED