# Zero-knowledge WebSocket relay

    pip install -r requirements.txt
    python test_relay.py
    python test_e2e.py         # stop any running server first
    python server.py            # terminal 1
    python client.py myroom     # terminal 2
    python client.py myroom     # terminal 3

Needs Python 3.9 or later.

## How it works
1. Two clients join a room. The server sends both a "ready" notice.
2. They swap X25519 public keys and derive one AES-256-GCM key per direction.
3. Users compare the safety code, which exposes a swapped key.
4. The server forwards binary frames without reading them.

## Limits
- The server still sees IP addresses, room names, timing and message sizes.
- It listens on localhost only. For real use, put it behind TLS (wss://).
- There is no user authentication, per-IP limit or connection cap.
- Keys last for one session and are not ratcheted.
- This is a learning project and has not been security audited.
