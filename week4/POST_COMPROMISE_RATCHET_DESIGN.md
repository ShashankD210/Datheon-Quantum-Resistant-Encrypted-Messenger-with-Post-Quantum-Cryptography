# Post-compromise security ratchet — protocol redesign specification

**Status: DESIGN REQUIRED — not implemented, not independently reviewed, and not production-ready.**

## 1. Why the current channel is insufficient

Week 4 currently derives each 100-message epoch key from the preceding directional
symmetric key using HKDF-SHA256. This limits key lifetime but introduces no new
secret entropy after session establishment. An attacker who learns a current
directional chain key can derive subsequent keys in that direction. Python and
the cryptography provider do not promise reliable zeroization of old key bytes.

Do not describe this mechanism as a Double Ratchet, post-compromise security (PCS),
or recovery after compromise. Do not enable it for sensitive production use.

The repository also contains an experimental Week 2 X25519 + ML-KEM-768 ratchet
prototype. Its review (`week2/REVIEW.md`) identifies that its initial setup does
not authenticate identities and that a state-stealing attacker who can also send
or alter messages may impersonate a participant and remain in the conversation.
The prototype's passive-observer recovery test is not proof of robust PCS. It is
not independently reviewed and must not be transplanted into Week 4 or promoted
to production as a substitute for the reviewed protocol/library required below.

## 2. Required target architecture

The replacement must be a reviewed, interoperable state machine built around an
established and independently reviewed Double Ratchet construction, rather than
an ad-hoc extension of the existing HKDF chain. The implementation should use
well-maintained cryptographic primitives and explicit protocol versioning.

Required properties:

- A fresh authenticated DH contribution is incorporated during message exchange
  so a participant can heal after an attacker loses access and an honest fresh
  secret is contributed.
- The initial root key is bound to the authenticated hybrid X25519 + ML-KEM
  handshake transcript, identities, role labels, negotiated suite and protocol
  version.
- Root, sending-chain, receiving-chain, header and any skipped-message keys are
  domain-separated with unambiguous KDF context.
- DH public keys and ratchet headers are authenticated as AEAD associated data.
- Message numbers, previous-chain lengths and bounded skipped-key handling have
  explicit replay, duplicate, out-of-order and denial-of-service semantics.
- Simultaneous DH updates, lost messages, reconnects, duplicate delivery and
  state rollback are specified and tested.
- Identity changes and downgrade attempts fail closed; safety-number verification
  remains out-of-band and is bound to the ratchet session.
- Persistent state is encrypted and integrity-protected. Rollback protection and
  crash-consistent atomic updates are required if state is persisted.
- Secret lifetime is minimized. The implementation documents that Python cannot
  guarantee complete memory zeroization and must not overclaim erasure.

## 3. Required state machine

At minimum, define and review these transitions before implementation:

1. **Initialize:** authenticate the hybrid handshake transcript and derive a
   root key plus independent directional initial chain keys.
2. **Send:** derive one message key, authenticate the ratchet header as AAD,
   encrypt with a unique nonce, advance the sending chain exactly once, and
   commit state atomically.
3. **Receive current chain:** authenticate the header and ciphertext, enforce
   sequence/replay limits, derive the message key, then advance receive state.
4. **Receive new DH key:** validate the DH public key, perform the specified
   root-key step, derive a new receiving chain, and update the sending ratchet
   according to the reviewed Double Ratchet state machine.
5. **Out-of-order receive:** derive and retain only bounded skipped-message keys;
   reject excessive gaps and expire skipped keys according to a documented rule.
6. **Failure/recovery:** on authentication failure, invalid transition, state
   rollback or resource-limit violation, stop the session without silently
   falling back to an older key or weaker protocol.
7. **Restart:** restore only authenticated, non-rollback state; otherwise require
   a fresh authenticated session and peer re-verification.

This is a requirements outline, not executable pseudocode. The exact algorithm,
KDF labels, header format and transition order must be taken from the selected
reviewed protocol specification and independently reviewed before coding.

## 4. Implementation and validation plan

- Select and document a maintained, independently reviewed Double Ratchet
  specification/library and verify its license, maintenance status, security
  advisories, supported platforms and interoperability. The Week 2 prototype is
  not the selected production implementation.
- Decide whether the hybrid post-quantum handshake is retained and precisely
  define how its output initializes the ratchet root key. Do not invent a
  proprietary hybrid ratchet.
- Write a protocol state-transition document and machine-readable test corpus
  before implementation.
- Test both directions, simultaneous DH ratchets, dropped/duplicated/reordered
  messages, replay, malformed headers, invalid DH values, skipped-key bounds,
  restart/crash recovery, rollback, identity rotation and downgrade attempts.
- Add property-based and fuzz testing for parser/state-machine boundaries.
- Demonstrate recovery only in the precise threat model where the attacker no
  longer controls either endpoint and a fresh authenticated contribution occurs.
  No ratchet can recover while an attacker continuously controls an endpoint.
- Obtain independent cryptographic review and interoperability testing against
  a separately maintained implementation.

## 5. Release acceptance criteria

PCS remains **BLOCKED** until all of the following are true:

- The selected protocol and library are documented and pinned.
- Independent review approves the exact protocol and implementation commit.
- Interoperability and adversarial state-machine tests pass in CI.
- Recovery tests demonstrate healing after compromise under the stated threat model.
- Rollback, skipped-key and persistence behavior have documented bounds.
- The security claims, limitations and incident-recovery runbook are updated.

Until then, retain the existing HKDF-only mechanism only as an explicitly
experimental key-lifetime reduction mechanism. Do not claim post-compromise
recovery and do not deploy with real sensitive data.


## 6. Reference protocol evaluation (2027-01-01)

The Signal Double Ratchet specification (revision 4) describes the symmetric
ratchet combined with a DH ratchet, and its integration guidance describes
post-PQXDH ratchet initialization. Signal's Sparse Post-Quantum Ratchet (SPQR)
project is a reference implementation for a post-quantum ratchet component that
can be used alongside DH ratchets. These are research and design references,
not a drop-in replacement for this application's Python protocol.

Before selecting an implementation, conduct a documented architecture and
license review, verify current maintenance and security advisories, define
authenticated hybrid-handshake binding and wire-format compatibility, and
establish independent interoperability tests. The existing Week 4 protocol has
no reviewed PQXDH handshake or compatible ratchet message header; importing an
isolated key-derivation crate would not supply those missing protocol properties.
Do not add an ad-hoc or unaudited PQ ratchet dependency and do not label the
current implementation PCS-capable.
