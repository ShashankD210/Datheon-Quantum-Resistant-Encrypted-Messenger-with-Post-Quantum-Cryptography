# Review of Week 2: Double Ratchet and Symmetric Message Encryption

## 1. The module card
Card text: combine a post-quantum KEM with AES-256-GCM for forward secrecy.

This is incomplete. KEM plus AES-GCM protects content but does not by itself give forward secrecy. That needs keys that are replaced and deleted.

Suggested wording:
> Build a hybrid ratchet (X25519 + ML-KEM) that derives a one-time AES-256-GCM key for each message and deletes used keys (forward secrecy), and regularly mixes in fresh key exchanges (post-compromise security).

My earlier wording suggested that per-message keys give both properties. Per-message keys give forward secrecy; fresh key exchanges give recovery after compromise.

## 2. Errors and weaknesses found in the first version
| # | Finding | Fix |
|---|---|---|
| 1 | The recovery test was misleading: it skipped messages a real thief would see | Test now follows every message and shows one later message is still exposed |
| 2 | Concurrent `encrypt` calls could reuse a key and nonce | Lock per session |
| 3 | Copying a session could reuse keys and nonces | Copy and pickle blocked |
| 4 | The same message key was used for both HMAC and AES | HKDF derives separate AES key and nonce |
| 5 | Root key was not bound to the public values exchanged | Transcript hash added to HKDF |
| 6 | Rejections raised different exception types | Single `RatchetError` |
| 7 | No protocol version in the header | Version byte added |
| 8 | Dependencies were not pinned | `requirements.txt` added |

The new wire format is not compatible with the first version.

## 3. What recovery really means here
If an attacker copies one side's state and only listens:
- messages already received and deleted stay protected;
- the next incoming chain can still be read;
- after a further exchange of replies, new messages are protected again.

An attacker who can also send or alter messages can use stolen state to impersonate and stay in the conversation. This design does not recover from that by itself.

## 4. Recommendations
**Before any real use**
1. Use a maintained, reviewed protocol library instead of this code.
2. Add an authenticated handshake (PQXDH-style) with identity key verification.
3. Put both identities in the associated data.
4. Get an independent cryptographic review.

**Next improvements**
1. Encrypted, rollback-protected state storage. Restoring an old state reuses nonces, which breaks GCM.
2. Expire skipped keys by age as well as count.
3. Reduce header size by sending post-quantum data less often, in chunks.
4. Encrypt headers if metadata matters.
5. Add published test vectors, property-based tests and fuzzing of `decrypt`.
6. Rate-limit invalid messages: each new-key header costs public-key work.

**Learning path**
1. Read the Double Ratchet specification.
2. Run the tests, then break one rule at a time (for example, stop deleting skipped keys) and see which tests catch it. Add tests where none do.
3. Compare this design with Signal's Triple Ratchet, which runs a sparse post-quantum ratchet beside the classic one.

## 5. References
- Double Ratchet specification: https://signal.org/docs/specifications/doubleratchet/
- Signal, SPQR and Triple Ratchet: https://signal.org/blog/spqr/
