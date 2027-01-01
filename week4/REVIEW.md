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
| High | Browser-driven security tests | Not implemented. Existing HTTP endpoint tests do not exercise a real browser engine; add an isolated Playwright/WebDriver job before relying on browser security behavior. |
| Medium | Structured audit events in Week 4 | Not implemented. Add privacy-reviewed events for verification, authentication failures and session closure without logging message content, keys or safety numbers. |
| Medium | Protocol fuzzing | Basic malformed, non-object, invalid-field and oversized-frame regression cases are added in this PR; sustained property-based fuzzing remains outstanding. |
| High | Authorized external penetration test | Not performed. Requires written scope, isolated infrastructure, remediation and retesting. |

The Week 4 passphrase-encrypted identity file, peer pinning, relay rate limits and idle
timeouts are already implemented; they should not be tracked as unbuilt recommendations.
