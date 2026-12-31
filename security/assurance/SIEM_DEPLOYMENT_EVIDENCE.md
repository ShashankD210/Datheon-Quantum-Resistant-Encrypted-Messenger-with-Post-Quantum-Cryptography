# SIEM deployment and receipt evidence record

**Status: NOT DEPLOYED.** This template does not represent a live endpoint, certificate, successful TLS session or received event.

## Change record

- Service/host:
- Forwarder product and exact version:
- Configuration management change ID:
- SIEM owner:
- Service owner:
- Deployment operator:
- Approved change window:
- SIEM collector DNS name and port:
- CA trust source/version:
- Client certificate serial/fingerprint and expiry (never attach private key):
- Secret manager reference (not secret contents):
- Config revision/digest:

## Verification matrix

| Test | Evidence | Result |
|---|---|---|
| Datheon journal source selected | Sanitized source config | NOT RUN |
| Allowlist/redaction verified | Sanitized sample event | NOT RUN |
| Valid mTLS accepted | Forwarder and collector logs | NOT RUN |
| Invalid CA/client rejected | Negative test record | NOT RUN |
| Event received and parsed | SIEM-side event ID and timestamp | NOT RUN |
| Bounded buffer/retry tested | Failure/recovery logs | NOT RUN |
| Certificate rotation tested | Change and validation record | NOT RUN |
| Host/forwarder restart tested | Recovery evidence | NOT RUN |
| Retention/access policy approved | SIEM owner sign-off | NOT RUN |

A local forwarder start or TLS handshake is insufficient. SIEM owner must confirm receipt, parsing, timestamp and expected fields at destination. Confirm credentials, room names, message content, ciphertext and key material are absent. Retain sanitized evidence only.

## Sign-off

- SIEM receipt event ID:
- Receipt timestamp:
- SIEM parser/index:
- Owner sign-off:
- Follow-up issues:
- Status: NOT DEPLOYED / RECEIPT NOT VERIFIED