# Phoenix autonomy fortress — hardening, 21 December 2026

The November and December payment and autonomy controls remain in their existing modules. This change strengthens the local Wave 4 primitives and the CLI verification command `padam phoenix fortress-gate`. All verification uses temporary files and generated test keys, with no transactions or remote state changes.

| No. | Implemented control |
| --- | --- |
| 1 | Capability redemption starts with an explicitly configured trusted issuer public key. |
| 2 | Optional SQLite nonce ledger preserves consumed and explicitly revoked capabilities across restarts and atomically rejects concurrent reuse. |
| 3 | Strict capability payload, signature, issuance time, expiration, lifetime and nonce validation. |
| 4 | Shard envelope validation checks version, recipient, epoch and expected shard index. |
| 5 | Quorum transcript rejects unknown, duplicate or insufficient participants; optional witness evidence verifies distinct trusted Ed25519 keys against the current transcript position. |
| 6 | Optional SQLite quorum transcript preserves the hash chain and serializes append operations. |
| 7 | Message sanitization reports control characters and truncation as unsafe. |
| 8 | Capsule verification rejects ambiguous, unsafe, duplicate and unsupported archive members. |
| 9 | Capsule verification supports complete trusted manifests and bounded streaming decompression. |
| 10 | Fallback route selection refuses paid routes without the caller explicitly enabling them. |
| 11 | MCP manifest pins support authorized enrollment, predefined pins and persistence in SQLite. |
| 12 | Recovery-zone calculation counts distinct shares, including replicated shares. |
| 13 | Critical intent checks require authenticated, single-use architect approval tied to the actor and action. |
| 14 | Latency tracking rejects invalid and nonfinite measurements. |
| 15 | HKDF validates key, domain, salt and output length. |
| 16 | Batch packing includes the exact serialized JSON envelope in its byte limit. |
| 17 | Witness commitments require correctly formed salts and digests. |
| 18 | SQLite integrity checking handles corrupt databases and compares the unrounded WAL size. |
| 19 | Hearth routing rejects unknown channels and returns only non-sensitive block classifications. |
| 20 | Key-buffer deletion verification first confirms that the sample is decryptable, then checks that the wiped key no longer decrypts it. |

The fortress-gate command runs twenty local checks. The separate regression suite exercises each implemented control. The dedicated CI workflow includes the new regression suite and Waves 3 and 4.

## Operator-controlled configuration

Provide `trusted_issuers` when constructing `SignedActionIntentCapability`, using keys independently approved by the operator. Pass `ledger_path` for persistent nonce storage. An empty trust registry rejects all issuers. Protect the database and its backups using the same access boundary as the operator policy.

For the intent checker, an approval flag alone cannot grant critical authority. Use an appropriate capability verifier configured with the architect's trusted public key, and a signed token naming the actor and action. These primitives do not sign or submit financial transactions.

Enroll plugin schemas through `allow_enrollment=True` in a trusted setup operation, or supply `trusted_pins`. Runtime verification should use the default enrollment-disabled mode and a persistent `db_path`.

A quorum transcript records and validates participant names and chain integrity. For authenticated evidence, obtain `attestation_challenge` before signing, and provide both the signatures and independently trusted public keys to `append`. The challenge is bound to the event and transcript position; stale signatures are rejected. An unsigned observation remains a record of supplied participant names. Persistent transcript verification establishes hash integrity, while authorization of critical actions and independent external timestamping remain separate controls. Persist the transcript with `db_path` when restart durability is needed.

Capsule checks without `expected_sha256` report structural validity only. Use an independent, trusted manifest for full content verification, and adjust the bounded archive limits to an operator-approved workload.

The fee packer checks local serialized size, with no provider billing guarantee. The deletion check validates a supplied mutable key buffer and test ciphertext. Physical media, copies, backups, storage keys and distributed recovery require independent operational verification.
