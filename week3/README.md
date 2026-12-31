# Zero-knowledge WebSocket relay

    pip install -r requirements.txt
    python test_relay.py
    python test_e2e.py         # stop any running server first
    python server.py            # terminal 1
    export DATHEON_ROOM_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
    python client.py myroom     # terminal 2
    python client.py myroom     # terminal 3 (same token, securely shared)

Needs Python 3.9 or later.

## How it works
1. Both clients join with the same room bearer token (at least 32 characters). The relay stores a SHA-256 digest and rejects a mismatched token before pairing.
2. They swap X25519 public keys and derive one AES-256-GCM key per direction.
3. Users compare the safety code, which exposes a swapped key.
4. The server forwards binary frames without reading them.

## Limits
- The server still sees IP addresses, room names, timing and message sizes.
- It listens on localhost only. For real use, put it behind TLS (wss://).
- Room admission uses a shared bearer token; the relay sees it during admission. Use TLS (wss://) outside loopback/trusted isolated networks. This is not user identity or protection from a malicious relay.
- The server caps concurrent connections globally and per source IP; reverse-proxy deployments must correctly preserve trusted client IP information.
- No account identity, authenticated room creation, token rotation/revocation registry, or relay-resistant authentication is implemented.
- Keys last for one session and are not ratcheted.
- This is a learning project and has not been security audited.
