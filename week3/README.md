# User-authenticated WebSocket relay

    pip install -r requirements.txt
    python test_relay.py
    python test_e2e.py         # stop any running server first

## Configure user credentials

The relay uses unique, high-entropy per-user credentials. The server stores only
SHA-256 digests in `DATHEON_RELAY_USERS`; clients receive their own credential
through a secret manager/environment injection. Generate independent secrets:

```sh
export ALICE_CRED="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export BOB_CRED="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export DATHEON_RELAY_USERS="$(python -c 'import os,json,hashlib; print(json.dumps({u:hashlib.sha256(os.environ[k].encode()).hexdigest() for u,k in [("alice","ALICE_CRED"),("bob","BOB_CRED")]}))')"
python server.py
```

The account registry is a JSON object mapping usernames to lowercase SHA-256
hex digests. Keep the registry private and rotate or revoke a user's credential
by replacing or removing its digest. For expiry, use an object entry with sha256 and
optional expires_at Unix timestamp. Prefer DATHEON_RELAY_USERS_FILE outside the
repository with POSIX mode 0600. Atomically replace the file and send SIGHUP;
changed or removed credentials have active sessions disconnected. A five-second
sweeper closes expired sessions. On Windows restart the relay after updates.
Environment JSON requires restart and remains supported for compatibility. Never put raw credentials in source
control.

The relay emits JSON audit events for authentication success/failure, room
admission decisions, connection-limit rejections and disconnects. Events include
source IP and, after successful authentication, username. They never include
credentials, room names or ciphertext. Protect logs as sensitive operational data
and apply retention/access controls at the host or log collector.

## Create and join an invited room

Room creation is explicit. The creator names one registered invitee; only those
two authenticated usernames can join the room. The room is not implicitly
created by the first joiner, preventing room-name squatting.

Creator (Alice):

```sh
DATHEON_RELAY_USERNAME=alice DATHEON_RELAY_CREDENTIAL="$ALICE_CRED" \
DATHEON_ROOM_INVITEE=bob python client.py create myroom
```

Invitee (Bob):

```sh
DATHEON_RELAY_USERNAME=bob DATHEON_RELAY_CREDENTIAL="$BOB_CRED" \
python client.py join myroom
```

Both clients compare the safety code out of band before sending messages.

## TLS and network exposure

The relay defaults to loopback. If binding to a non-loopback interface, it
requires `DATHEON_TLS_CERT` and `DATHEON_TLS_KEY` and enforces TLS 1.2+.
Set `DATHEON_RELAY_HOST=0.0.0.0` only behind an appropriately secured network
and use a `wss://host:8765` client URL. Never send credentials over plain
`ws://` on an untrusted network.

## Security controls and limits

- Per-user random bearer credentials; constant-time digest comparison.
- Explicit create/join; creator and one named invitee are the only room members.
- Duplicate room creation, nonexistent room joins, wrong credentials and
  non-invited accounts are rejected.
- Global and per-source-IP connection limits and per-client message rate limits.
- The relay still sees usernames, room names, IPs, timing and message sizes.
- A compromised relay can deny service and observe metadata; E2E encryption and
  out-of-band safety-code comparison remain required.
- User credentials are bearer secrets, not a complete account/identity system;
  use TLS, rotate credentials after suspected exposure, and keep registry
  configuration in a protected secret-management system.
- This is a learning project and has not been independently security audited.


## Resource exhaustion and audit operations

Run python load_test.py for a bounded local admission-limit smoke test. This
verifies per-source-IP connection rejection only; it is not a throughput or
production capacity benchmark. The relay emits structured JSON to stdout.
Forward service logs to the central SIEM over mutually authenticated TLS,
restrict access, and apply approved retention and alerting. See ops/README.md.
