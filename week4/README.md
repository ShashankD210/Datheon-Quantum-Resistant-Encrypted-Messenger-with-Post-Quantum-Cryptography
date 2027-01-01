# QSecure: encrypted chat with security verification

## Run and test

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python -m unittest test_security.py -v
python -m unittest test_network.py -v
python -m unittest test_protocol_fuzz.py -v
pip install -r requirements-browser.txt
python -m playwright install chromium
python -m unittest test_browser.py -v
python test_native_keyring.py
python relay.py
```

Start the web and terminal clients in separate terminals as needed:

```sh
python web.py
python terminal.py
```

Open the exact loopback URL printed by the web server. The demonstration relay is loopback-only
and unauthenticated; it must not be exposed remotely. It emits minimal JSON audit events to stdout for connection lifecycle, pairing, expiry,
protocol errors and rate limiting. An allowlist excludes message content, ciphertext, keys,
tokens, peer identifiers and safety numbers. No SIEM destination is configured by this project.

## Identity storage and peer verification

Native OS-backed identity storage uses `--identity keyring://alice` with macOS Keychain,
Windows Credential Manager, or Linux Secret Service. The native backend must be available
and unlocked. The application fails closed when a supported backend cannot be used.
Encrypted identity files are also supported using scrypt-derived AES-256-GCM keys and
`QSECURE_IDENTITY_PASSWORD` supplied through a secret manager or protected environment
injection. Do not put passphrases in command-line arguments or source control.

Read [KEY_MANAGEMENT.md](KEY_MANAGEMENT.md) before migration, backup, rotation or recovery.
After identity rotation, peers must verify the new fingerprint out of band. Compare safety
numbers over an independent channel before accepting a peer.

## Protocol and security limits

| Threat | Demonstration control | Remaining limitation |
|---|---|---|
| Relay/network reads message contents | End-to-end AES-256-GCM | Relay still observes metadata and can deny service |
| Record now, decrypt later | ML-KEM-768 combined with X25519 | Independent protocol review remains outstanding |
| Altered messages | GCM authentication | Depends on correct key/nonce lifecycle |
| Replay/reordering | Strict sequence numbers | Full protocol review still required |
| MITM | Safety number and pinned peer identity | Users must verify out of band |
| Browser-origin abuse | Loopback bind, Host check, token, CSP | Local endpoint configuration still matters |

Week 4 evolves directional channel keys every 100 messages using a one-way HKDF chain.
This is not a complete double ratchet or fresh-entropy post-compromise ratchet. A compromised
current key can expose future epochs, and Python cannot guarantee erasure of old key bytes.

The BB84 component is a classical simulation and does not supply keys to the chat. The
"Numbers match" control records the user's own verification; software cannot perform that
out-of-band check on the user's behalf.

## Related relay operations

Week 3 is the separate authenticated WebSocket relay. Its per-user bearer credentials support
expiry, POSIX SIGHUP reload and active-session disconnection on credential change, removal or
expiry. Windows operators must restart the relay after registry changes. See
[week3/README.md](../week3/README.md) for the protected registry file, TLS and audit controls.
Week 3 credentials are not a complete identity-provider or account-management system.

## Native keyring testing

CI executes real native set/get/delete smoke tests on Ubuntu Secret Service, Windows Credential
Manager and macOS Keychain. These tests validate basic integration on CI runners; they do not
certify the local desktop unlock policy, endpoint ACLs, backups or operational configuration.

## Security status

This is an educational/research project, not approved for production. Independent ML-KEM
cross-implementation validation, independent cryptographic review and an authorized external
penetration test remain NOT PERFORMED / NOT COMMISSIONED. Do not use real sensitive data.


## CI dependency pin follow-up (2027-01-01)

The first CI run for the hardening branch found that the pinned Hypothesis version
`6.184.1` was not available from the package index used by GitHub Actions. The
dependency is now pinned to `6.179.0`, which was present in the index's available
release list. A new run must complete for the corrected commit; this dependency fix
is not itself evidence that the Python, browser or native-keyring tests pass.


## Cross-browser CI coverage

The Playwright smoke test is parameterized with `DATHEON_BROWSER` and can run
against Chromium, Firefox or WebKit. CI pins the browser runner to Ubuntu 24.04
to avoid unsupported changes behind the `ubuntu-latest` alias. Install the
selected browser with:

```sh
python -m playwright install --with-deps chromium
DATHEON_BROWSER=chromium python -m unittest test_browser.py -v
```

Use `firefox` or `webkit` in both commands for the other engines. These are
smoke tests, not a complete browser penetration test. Confirm all three CI matrix
checks pass on the exact commit before recording cross-browser coverage as
complete.


## Cross-browser CI coverage

The Playwright smoke test is parameterized with `DATHEON_BROWSER` and can run
against Chromium, Firefox or WebKit. CI pins the browser runner to Ubuntu 24.04
to avoid unsupported changes behind the `ubuntu-latest` alias. Install the
selected browser with:

```sh
python -m playwright install --with-deps chromium
DATHEON_BROWSER=chromium python -m unittest test_browser.py -v
```

Use `firefox` or `webkit` in both commands for the other engines. These are
smoke tests, not a complete browser penetration test. Confirm all three CI matrix
checks pass on the exact commit before recording cross-browser coverage as
complete.
