# Authorized penetration test work order

**Status: NOT AUTHORIZED / NOT COMMISSIONED.** This document does not authorize testing of any live third-party system.

## Preconditions

Before testing, system owner and assessor must sign rules of engagement identifying exact assets, environment, dates, source IPs, accounts, permitted techniques, rate limits, emergency contacts, data handling and stop conditions. Use a dedicated non-production environment with synthetic data.

## In-scope components

- Week 3 WebSocket relay and authenticated room admission.
- Week 4 demo relay and clients in a controlled lab only.
- Credential registration, expiry, revocation and session cleanup.
- Resource limits, malformed input, reconnect behavior and denial-of-service resilience.
- Browser-facing endpoints and deployment configuration only where explicitly authorized.
- CI/release and dependency supply chain using non-destructive checks.

## Test themes

- Authentication bypass, token replay, credential leakage and revocation races.
- Authorization bypass, room invitation abuse and cross-room access.
- WebSocket abuse, malformed/oversized frames, slow clients and connection exhaustion.
- Rate-limit bypass, resource exhaustion and recovery.
- TLS configuration, certificate validation and transport downgrade in test deployments.
- Browser security controls, input validation and session handling.
- Secret exposure, dependency risks and CI permission misconfiguration.

No destructive testing, persistence, lateral movement, social engineering, production access or denial-of-service against shared infrastructure unless explicitly and separately authorized.

## Safety and reporting

Establish monitoring and stop-work contact. Stop on unexpected production impact, sensitive data exposure or service instability. Preserve minimal evidence, redact credentials and personal data, and transfer reports securely. Findings must include reproducible evidence, severity, affected commit/configuration and remediation. Retest after fixes.

## Completion evidence

- Signed rules of engagement and owner authorization:
- Assessor and test dates:
- Target environment identifier:
- Report reference and digest:
- Findings/remediation PRs:
- Retest result:
- Owner acceptance:
- Status: NOT AUTHORIZED / NOT COMMISSIONED