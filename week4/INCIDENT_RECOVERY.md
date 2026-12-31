# Week 4 incident response and post-compromise recovery

## Security properties currently implemented

The Week 4 channel performs a one-way HKDF key update after each 100 successfully
sent or received messages. Both directions derive their next key from the current
directional key and the epoch sequence. This limits the lifetime of an AES-GCM
key and, in a model with reliable erasure, makes earlier epochs harder to recover
from a later key disclosure.

This is **not a complete double ratchet or post-compromise security (PCS)
protocol**. The implementation has no fresh authenticated DH/KEM contribution
during an established session. Anyone who obtains a current channel key can
derive subsequent keys. Python object lifetime and the cryptography provider do
not guarantee that prior key bytes are erased. Do not describe this as forward
secrecy or PCS, and do not use it as a production security boundary.

## Manual recovery procedure

Treat suspected endpoint, identity-key, credential, or channel-key exposure as
a security incident. The following procedure is deliberately fail-closed:

1. **Contain:** stop the affected clients and terminate all sessions. Do not
   continue chatting over a session whose endpoint or key state may be exposed.
2. **Preserve evidence:** record the incident time, affected devices, account
   names, room names, software commit, logs and relevant host telemetry. Do not
   copy private key material into tickets or chat.
3. **Recover the endpoint:** rebuild or remediate the affected device from a
   trusted image, rotate OS credentials and remove persistence before creating
   replacement cryptographic identities.
4. **Rotate relay access:** revoke the affected Week 3 user credential by
   removing/replacing its digest in `DATHEON_RELAY_USERS`; generate a new
   high-entropy per-user credential and distribute it through an approved
   secret channel. Restart the relay after the registry update.
5. **Rotate identity:** generate a new ML-DSA identity using
   `python identity.py rotate --identity keyring://<account>` for a native
   keyring identity, or the encrypted-file form with its passphrase variable.
   If the old endpoint is untrusted, do this only from the recovered device.
6. **Notify peers out of band:** contact each peer using a previously trusted
   channel. Provide the new fingerprint and verify it through a second,
   independent channel (in person or a separately authenticated call).
7. **Replace pins deliberately:** peers must compare the new fingerprint,
   explicitly confirm the change, and only then replace the old pin. Never
   disable pin checking or accept a changed fingerprint solely because a
   reconnect failed.
8. **Re-establish sessions:** start entirely new sessions after all participants
   have completed identity verification. Do not resume old channel state.
9. **Review and close:** inspect relay and endpoint logs, determine the likely
   compromise window, document affected data and actions, and obtain a
   retest/incident sign-off.

## Recovery limitations

- There is no remote revocation service or certificate transparency log. Each
  peer must be contacted and update its pin independently.
- A malicious or compromised relay can deny service and observe metadata.
  E2E identity verification is still required.
- A stolen identity seed can be used to impersonate its owner until peers
  replace the pinned fingerprint; changing the local key does not remotely
  revoke the stolen one.
- If a keyring is unavailable or locked, the application should fail closed.
  Encrypted-file backups must be kept separately from their passphrase.
- This runbook is an operator procedure, not an automated recovery protocol.
  A real PCS design requires a reviewed authenticated fresh-entropy ratchet
  (including transcript binding, simultaneous update handling, replay/order
  semantics, rollback resistance, and recovery tests) and independent review.

## Validation and deployment gate

The current symmetric key evolution has unit coverage across multiple epochs.
It has not received an independent cryptographic review. The custom ML-KEM
implementation has ACVP regression coverage but no independent cross-
implementation certification. Production use remains prohibited until an
independent cryptographic assessment and penetration test have been completed
and all critical/high findings have been resolved and retested.
