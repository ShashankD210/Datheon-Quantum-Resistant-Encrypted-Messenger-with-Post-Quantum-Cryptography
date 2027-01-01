# SIEM forwarding deployment and verification

**Status: NOT DEPLOYED — this runbook and configuration guidance do not prove that a
collector is configured, reachable, or receiving Datheon events.**

## 1. Data flow

Week 3 emits structured JSON audit events to stdout. Under the sample systemd
unit, journald receives stdout/stderr with the identifier `datheon-relay`.
A host-level forwarder (Vector, Fluent Bit, rsyslog or OpenTelemetry Collector)
must read only the approved journal stream and forward it to the organization's
SIEM using mutually authenticated TLS.

Do not forward over plaintext syslog. Do not include credentials, room names,
ciphertext, message bodies, identity seeds or private keys. Source IPs and
usernames are personal/security-sensitive data; apply access control, retention
and privacy policy.

## 2. Required deployment inputs

The service owner and SIEM owner must agree and record:

- SIEM collector DNS name and port, approved by network/security operations.
- CA trust bundle, client certificate and private key provisioned by the host
  secret/certificate manager (never committed to this repository).
- Certificate rotation owner and expiry alert threshold.
- Approved event schema, field allowlist, facility/severity mapping and timestamp
  policy.
- Queue/disk limits, back-pressure behavior, retry policy and maximum outage
  buffer; define whether the relay is allowed to continue when forwarding fails.
- Data residency, access roles, retention and deletion requirements.
- On-call contacts and a change/rollback window.

## 3. Deployment sequence

1. Install and patch the selected forwarder on the relay host.
2. Configure its input to select only the Datheon relay journal identifier.
3. Apply an explicit field allowlist. Drop unexpected fields and redact any
   sensitive fields before network transmission.
4. Configure TLS with CA validation and client-certificate authentication.
   Private key files must be readable only by the forwarder service identity.
5. Configure bounded persistent buffering, retry/backoff, disk watermarks and
   alerts for queue growth, delivery failures and certificate expiry.
6. Configure the SIEM parser and alerts for
   `authentication_rejected`, `connection_rejected`, `credential_revoked`,
   `credential_expired` and repeated `room_admission_rejected` events.
7. Restart the forwarder and verify service health, TLS handshake, collector
   receipt and parsed fields with the SIEM owner.
8. Record the host, forwarder version, config revision, collector identity,
   test-event ID, receipt timestamp and operator approval in the controlled
   deployment record. Do not put private certificate material in the record.

## 4. Verification and failure tests

Perform these tests in an authorized non-production environment first:

- Generate one benign test event and confirm exactly the expected fields arrive.
- Confirm credentials, room names, ciphertext and message content are absent.
- Validate that an untrusted CA and a client without a valid certificate are
  rejected by the collector.
- Interrupt collector connectivity; verify bounded buffering, retries, alerts,
  disk limits and documented relay behavior.
- Restore connectivity; verify queued events drain without unbounded duplication.
- Expire/rotate the client certificate and prove renewal works before expiry.
- Restart the host and forwarder; confirm persistent queue/state behaves as
  documented and no event stream is silently lost.
- Confirm time synchronization, event timestamps, access control and retention.

A successful local TLS connection is not sufficient. The SIEM owner must confirm
receipt and parsing at the destination. Retain sanitized test evidence and
operator sign-off.

## 5. Example Vector configuration (adapt before use)

The following is a template, not a ready-to-run deployment. Confirm the exact
Vector version and schema supported by the installed release. Provision the
certificate paths through host configuration management.

```toml
[sources.datheon_journal]
type = "journald"
include_units = ["datheon-relay.service"]

[transforms.allowlisted_events]
type = "remap"
inputs = ["datheon_journal"]
source = '''
. = {
  "timestamp": .timestamp,
  "host": .host,
  "unit": ._SYSTEMD_UNIT,
  "priority": .PRIORITY,
  "message": .message
}
'''

[sinks.siem]
type = "socket"
inputs = ["allowlisted_events"]
mode = "tcp"
address = "siem-collector.example.invalid:6514"
encoding.codec = "json"

[sinks.siem.tls]
enabled = true
verify_certificate = true
ca_file = "/etc/datheon/pki/siem-ca.pem"
crt_file = "/etc/datheon/pki/forwarder-client.pem"
key_file = "/etc/datheon/pki/forwarder-client-key.pem"
```

Replace the placeholder address and validate configuration against the exact
installed Vector release before activation. The transform intentionally forwards
only a minimal allowlist; adapt fields only after reviewing actual event schema.
The service account must have journal-read access and no broader privileges than
required. Keep the private key outside the repository.

## 6. Evidence register

| Evidence | Required value |
|---|---|
| Deployment host / environment | Recorded by operator |
| Forwarder and version | Recorded by operator |
| Configuration revision | Hash or controlled change ID |
| Collector identity | Approved DNS name / service identity |
| mTLS validation | Pass/fail plus timestamp |
| SIEM receipt and parser check | Test event ID and SIEM record reference |
| Outage/recovery test | Result and evidence reference |
| Data minimization review | Reviewer and approval |
| Operational owner | Named service owner |
| Status | NOT DEPLOYED until all required evidence is approved |

Do not mark this control deployed based on a committed template or CI test.


## 7. Current deployment boundary

This repository has no provisioned relay host, approved SIEM endpoint, client
certificate, CA bundle, service identity or operator authorization. Therefore
no live forwarder was installed and no event was transmitted to an external
collector during this repository change. The existing configuration remains a
template. Do not set the status to deployed until the service owner and SIEM
owner complete the deployment and destination-side receipt evidence above.


## 7. Current deployment boundary

This repository has no provisioned relay host, approved SIEM endpoint, client
certificate, CA bundle, service identity or operator authorization. Therefore
no live forwarder was installed and no event was transmitted to an external
collector during this repository change. The existing configuration remains a
template. Do not set the status to deployed until the service owner and SIEM
owner complete the deployment and destination-side receipt evidence above.
