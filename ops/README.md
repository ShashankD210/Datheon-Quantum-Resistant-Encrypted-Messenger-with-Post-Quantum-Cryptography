# Operations and centralized audit logging

Keep the Week 3 registry outside the checkout at /etc/datheon/relay-users.json.
Set DATHEON_RELAY_USERS_FILE in /etc/datheon/relay.env. Use owner-only 0600
permissions on POSIX. Replace the file atomically, then send SIGHUP. Changed or
removed credentials have live sessions closed; expiry is enforced by a five-second
sweeper. Invalid registry updates leave the previous registry active. On Windows,
restart the service after changes.

The relay writes structured JSON to stdout. The sample systemd unit routes
stdout/stderr to journald with identifier datheon-relay. Configure the approved
host journal forwarder (rsyslog, Fluent Bit, Vector or OpenTelemetry Collector)
to ship records to the central SIEM using mutually authenticated TLS. Never use
plaintext syslog forwarding.

Recommended controls:
- Restrict access by role; records include source IP and username.
- Suggested retention: 90 days raw events and 365 days searchable summaries,
  subject to approved legal/privacy policy.
- Alert on authentication_rejected, connection_rejected, credential_revoked,
  credential_expired and repeated room_admission_rejected.
- Use authenticated time synchronization and retain ingestion timestamps.
- Monitor forwarding failures, queue depth, disk use and collector certificate expiry.
- Never ingest credentials, room names, ciphertext or message content.

Adapt stdout forwarding to Windows Event Log and macOS unified logging.
The supplied systemd unit is Linux-specific.
