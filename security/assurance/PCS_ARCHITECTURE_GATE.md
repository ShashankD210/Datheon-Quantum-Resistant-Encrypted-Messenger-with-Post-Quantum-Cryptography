# Production post-compromise security architecture gate

**Status: BLOCKED — no production PCS ratchet is approved or implemented by this document.**

## Security objective

After an attacker obtains current session state, later authenticated fresh entropy from an uncompromised peer must allow legitimate participants to recover confidentiality and authenticity, subject to a stated attacker model. Deriving new keys from a compromised chain key does not provide this property.

## Non-negotiable requirements

- Select a maintained, independently reviewed secure-messaging protocol/library with a documented post-quantum design; do not invent a ratchet here.
- Define authenticated identity binding, initial handshake, downgrade resistance, transcript binding and key confirmation.
- Define how fresh DH/KEM entropy is contributed, authenticated and mixed into root state.
- Define active-attacker behavior: injection, reordering, replay, delay and malicious relay.
- Specify rollback protection, crash consistency, skipped-key limits, replay windows, key lifecycle and secure storage.
- Define recovery conditions and cases where recovery cannot occur.
- Address multi-device, device replacement, identity changes, rotation and recovery UX.
- Provide interoperability vectors and migration/versioning strategy.
- Obtain independent protocol and implementation review before production use.

## Candidate evaluation

Evaluate established secure-messaging designs and maintained implementations, including Signal's post-quantum ratchet work, against licensing, platform support, API stability, audit history, threat model, interoperability and operations. Verify current upstream specifications and implementation status before selecting a dependency. A protocol name or research paper alone does not establish deployable production code.

## Required evidence

1. Architecture decision record naming selected protocol/library and exact upstream version/commit.
2. Threat model and security properties mapped to protocol states.
3. Independent review of implementation and integration boundary.
4. Cross-platform interoperability and adversarial state-machine tests.
5. Crash/rollback/replay and active-attacker recovery tests.
6. Key lifecycle, backup, migration and incident-recovery design.
7. Independent review sign-off for integration commit.

Until evidenced and approved, mark PCS NOT PROVIDED. Week 2 experimental code and Week 4 periodic symmetric HKDF evolution do not satisfy this gate.