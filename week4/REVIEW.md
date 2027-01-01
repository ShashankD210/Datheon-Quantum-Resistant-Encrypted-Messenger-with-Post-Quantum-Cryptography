# Review of version 1

## Errors found (reproduced) and fixed
| # | Error | Effect | Fix |
|---|---|---|---|
| 1 | Relay kept a client that had left while waiting | The next client was paired with a dead connection | Relay discards it |
| 2 | Terminal allowed very long messages | A 70,000 character message ended both sessions | 2,000 character limit with a warning |
| 3 | "Verified" flag survived disconnect | State still said verified after close | Flag is reset |
| 4 | Invalid JSON sent to the web client | Request handler crashed with no response | Returns 400 |
| 5 | Relay not running | Client ended with a raw traceback | Short error message |

## Also improved
- Optional saved identity (`--identity`) and peer pinning (`--pin`).
- Web page reports a refused token instead of "not reachable".
- Network tests added for delivery, tampering, pinning and web input.

## Remaining recommendations and implementation status

| Priority | Item | Status and next action |
|---|---|---|
| Critical | TLS and client authentication for Week 4 relay | Not implemented. Keep the relay loopback-only; do not expose it remotely. |
| Critical | Complete post-compromise-secure DH/KEM ratchet for Week 4 | Not implemented. The existing 100-message HKDF chain is not a complete DH/KEM ratchet. Follow `POST_COMPROMISE_RATCHET_DESIGN.md`, then obtain independent protocol review before deployment. |
| High | Independent cryptographic review and ML-KEM cross-implementation validation | Not performed. Commission qualified reviewers and retain signed reports and remediation evidence. |
| High | Browser-driven security tests | Added an isolated Chromium smoke job using Playwright. It checks security headers, token rejection, UI controls and safe text rendering of hostile-looking content. Cross-browser coverage, deeper navigation/origin tests and broader browser threat testing remain outstanding. |
| Medium | Structured audit events in Week 4 | Implemented minimal JSON events for connection acceptance/rejection, pairing, expiry, protocol errors, rate limiting and closure. The event allowlist excludes message content, ciphertext, keys, tokens, peer identifiers and safety numbers. SIEM forwarding remains an operator task. |
| Medium | Protocol fuzzing | Added bounded Hypothesis property-based tests over arbitrary byte frames and generated JSON objects, plus explicit invalid UTF-8, malformed JSON and size-boundary cases. Longer-running coverage-guided fuzzing remains outstanding. |
| High | Authorized external penetration test | Not performed. Requires written scope, isolated infrastructure, remediation and retesting. |

The Week 4 passphrase-encrypted identity file, peer pinning, relay rate limits and idle
timeouts are already implemented; they should not be tracked as unbuilt recommendations.


## CI follow-up — dependency resolution (2027-01-01)

GitHub Actions run `53079209099` exposed a shared dependency-install failure:
`hypothesis==6.184.1` could not be resolved from the package index available to
the runners (the returned available-version list ended at `6.179.0`). This stopped
the Python 3.11/3.13, Ubuntu/Windows/macOS native-keyring and Chromium browser jobs
before their tests ran. The Rust job completed successfully. The Hypothesis pin is
corrected to `6.179.0`; rerun CI on the new branch head and verify every job before
marking this review item validated. No test pass is inferred from the pin change.


## CI follow-up — paired socket test and browser runner (2027-01-01)

Run `53079685014` successfully installed the corrected Hypothesis pin. Both
Python versions passed Week 2 and Week 4 security tests but failed the Week 4
network suite: the paired-close test read the first socket's initial role banner
as though it were EOF. The test now consumes and validates that banner before
sending malformed JSON and asserting closure of both peers.

The browser job installed Python dependencies but Playwright 1.55.0 rejected the
Ubuntu 26.04 image behind `ubuntu-latest`. CI now pins this job to Ubuntu 24.04
and runs the parameterized smoke suite across Chromium, Firefox and WebKit.
The next run must verify the fixes; no pass is inferred from the code changes.


## CI follow-up — paired socket test and browser runner (2027-01-01)

Run `53079685014` successfully installed the corrected Hypothesis pin. Both
Python versions passed Week 2 and Week 4 security tests but failed the Week 4
network suite: the paired-close test read the first socket's initial role banner
as though it were EOF. The test now consumes and validates that banner before
sending malformed JSON and asserting closure of both peers.

The browser job installed Python dependencies but Playwright 1.55.0 rejected the
Ubuntu 26.04 image behind `ubuntu-latest`. CI now pins the browser runner to
Ubuntu 24.04 and runs the parameterized smoke suite across Chromium, Firefox and
WebKit. The next run must verify the fixes; no pass is inferred from the code
changes.
