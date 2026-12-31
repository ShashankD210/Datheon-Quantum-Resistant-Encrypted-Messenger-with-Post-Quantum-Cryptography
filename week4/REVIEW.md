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

## Recommendations, not yet built
| Priority | Item | Why |
|---|---|---|
| High | TLS and client authentication on the relay | Metadata is visible and anyone can connect |
| High | Passphrase encryption of the identity key | A copied file allows impersonation |
| Medium | Key ratchet within a session | Limits damage if a session key leaks |
| Medium | Rate limits and idle timeouts on the relay | Resists denial of service |
| Medium | Browser test of the web page | Not yet done |
| Low | Audit log of verification and failure events | Useful for incident handling |
