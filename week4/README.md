# QSecure: encrypted chat with security verification

## Run
    pip install -r requirements.txt
    python -m unittest -v          # security tests
    python relay.py                # terminal 1
    python web.py                  # terminal 2, open the printed link
    python terminal.py             # terminal 3

Open the printed link exactly as shown (`127.0.0.1`, not `localhost`).

## Keep identities and pin your peer
    export QSECURE_IDENTITY_PASSWORD='a-long-unique-passphrase-from-your-password-manager'
    python web.py --identity alice.key --pin alice-peer.pin
    python terminal.py --identity bob.key --pin bob-peer.pin

Identity files are stored in authenticated encrypted files using scrypt-derived AES-256-GCM keys. Set the passphrase
through `QSECURE_IDENTITY_PASSWORD` (or `--identity-password-env`); do not put it in
command-line arguments or source control. Existing plaintext seed files are migrated
on first successful load. Read `KEY_MANAGEMENT.md` before migrating, backing up or
rotating identities. Use `python identity.py rotate --identity alice.key` only after
making a secure backup; peers must re-verify the new fingerprint out of band.

The relay pairs clients two at a time. Use `web.py --web-port 8002` for a second browser client.

## Demo script
1. Start the relay and two clients.
2. Compare the safety numbers, then press "Numbers match" (terminal: `/verify`).
3. Send messages. The relay prints ciphertext only.
4. Run BB84 with and without an eavesdropper (`/bb84`, `/eve`).
5. Restart with `python relay.py --tamper`. The receiver shows COMPROMISED and closes.

## Four-week plan
Weeks 1-3 are a proposal; only the Week 4 brief was supplied.

| Week | Goal | Files |
|---|---|---|
| 1 | Threat model, BB84 simulation | bb84.py |
| 2 | Post-quantum handshake and encryption | qcrypto.py |
| 3 | Relay, session handling, security tests | relay.py, session.py, test_security.py |
| 4 | Terminal and web interface with verification | terminal.py, web.py, index.html |

## Threat model
| Threat | Control |
|---|---|
| Relay or network reads messages | End-to-end AES-256-GCM |
| Record now, decrypt later | ML-KEM-768 combined with X25519 |
| Message or handshake altered | GCM tag, ML-DSA-65 signature |
| Replay or reordering | Strict sequence number |
| Man in the middle | Safety number compared out of band, then pinned peer identity |
| Other web pages calling the local client | Loopback bind, Host check, random token |
| Script or escape-code injection from peer | textContent, CSP, control-character filtering |

## Identity storage and lifecycle

For native OS-backed storage, install `requirements.txt` and use
`--identity keyring://alice` (macOS Keychain, Windows Credential Locker, or
Linux Secret Service). The app fails closed if no supported native backend is
available. Encrypted identity files remain supported with
`QSECURE_IDENTITY_PASSWORD`.

Week 4 updates directional channel keys every 100 messages using a one-way
HKDF chain. This is bounded key evolution, not a complete double ratchet or
post-compromise security: a compromised current key exposes future epochs and
Python cannot guarantee erasure of old key bytes. See
`INCIDENT_RECOVERY.md` for the manual recovery procedure.

## Key lifecycle and security limits (learning project, not for production)
- Identity rotation replaces the long-term identity; back up securely and re-verify the new fingerprint with every peer out of band.
- Passphrase loss means the encrypted identity cannot be recovered; there is no escrow or recovery key.
- Week 3 credential revocation requires removing the user's digest from `DATHEON_RELAY_USERS` and restarting the relay; active sessions are terminated. There is no automated expiry service.
- Automatic symmetric channel key evolution is enabled every 100 messages; it does not provide post-compromise security. After suspected compromise, follow the manual incident response and identity replacement steps in `INCIDENT_RECOVERY.md`.
- Week 4's unauthenticated TCP relay now rejects non-loopback bind addresses. It has no TLS or user authentication; do not expose it remotely. Use the authenticated Week 3 relay over TLS for remote transport.
- The project has not received an independent cryptographic review or penetration test. Do not deploy with real data.
- "Numbers match" records the user's own check; software cannot do it for them.
- BB84 is a classical simulation and supplies no key to the chat.


Run python test_native_keyring.py on a host with its native keyring unlocked.
CI executes real set/get/delete smoke tests on Windows, macOS and Linux. CI
does not certify local desktop unlock policy, backups or endpoint configuration.
