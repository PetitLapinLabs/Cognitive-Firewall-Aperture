# Sealed synthetic operations

`sealed_boundary.py` adds authenticated encryption, durable nonce reservations and manual key rotation to the [durable boundary](DURABLE.md).

One trusted host owns the sealed capability and fixed local receiver. Relay receives an opaque reference. The host retains the approved amount, synthetic note, CFA permit and encryption key.

The implementation uses `cryptography`'s native `AESGCM` with independently generated 256-bit keys. It introduces no new cipher.

## Verification

The sealed tests are included in both verified 138/138 native suite runs. See [README.md](README.md) for the pinned Windows environment and complete procedure.

    .\.venv\Scripts\python.exe -B -m unittest -v test_sealed_boundary

## Host interface

Provision a fresh configuration with `mode=durable.Mode.SEALED` and call `SealedOwner.create(config)`.

A trusted host constructs a frozen durable `Approval` and `Binding` using the current epoch.

    grant = owner.issue(approval, synthetic_note)
    result = await owner.execute(
        grant, approval, {"ref": grant.ref}
    )

The request must contain exactly one `ref` field holding 64 lowercase hexadecimal characters. The approved call ID remains the native tool call ID.

| Host operation | Purpose |
|---|---|
| `owner.issue(approval, synthetic_note)` | Reserve a nonce, issue CFA authority and publish a sealed grant |
| `owner.execute(grant, approval, {"ref": grant.ref})` | Invoke the native Relay path |
| `owner.rotate()` | Advance the epoch and generate an independent key |
| `owner.revoke(grant, approval)` | Revoke active CFA authority |
| `owner.recover(approval)` | Perform passive historical receipt lookup |

The reference alone confers no authority. The host retains the exact registered immutable grant instance and its independent envelope commitment. Reconstructing an equivalent object does not register a capability.

## Protected provisioning

The private provisioner installs `sealed_counter` and `sealed_envelope` during the owner initialization transaction.

All three durable databases record the trusted mode and bind it into their role-specific fingerprints. A plain configuration cannot open sealed files, even with matching namespace, generation and signing secret.

Open and admission require the sealed tables and current counter. Missing mandatory state fails closed. Direct durable execution cannot satisfy protected admission with a signed permit alone.

A correctly configured durable owner can reopen for passive receipt lookup. Sealed admission requires the original live host, registered grant and active cipher.

The host must keep its configuration, CFA secret, private methods, capability registry, database files and issuance and rotation interfaces inaccessible to untrusted callers.

## Key lifetime and rotation

Each epoch uses `AESGCM.generate_key(bit_length=256)`. The wrapper retains one active cipher in memory. The CFA signing secret is a separate host-managed secret.

Manual rotation holds the wrapper lock, discards the active cipher and registered capabilities, advances the durable epoch, initializes a new counter and generates an independent random key.

A failed rotation leaves the host closed. Earlier keys are never restored. Work following successful rotation requires a new approval, work ID and call ID.

The wrapper provides no encryption-key import, export, persistence or restart recovery. Dropping a cipher reference provides no secure-erasure guarantee. Native allocations, Python object lifetime, paging, crash dumps and process inspection remain outside the confidentiality claim.

## Durable nonce allocation

Each key permits at most **1,048,576 (`2^20`) encryption reservations**. A trusted host can configure a smaller `attempt_limit` for testing.

`sealed_counter` records the reservation count for each epoch in the owner database.

1. Acquire the wrapper lock and owner `BEGIN IMMEDIATE` transaction.
2. Validate the current durable epoch and counter.
3. Increment the counter with an exact conditional update and readback.
4. Commit the reservation before CFA issuance and encryption.
5. Encode the reserved positive integer as a 12-byte big-endian nonce.

A reservation remains spent after later issuance, encryption, publication or grant-return failure. Exhaustion requires successful rotation.

A fresh independent key permits a new counter starting at one. The envelope table additionally enforces `(epoch, nonce)` uniqueness.

The bound counts reservations. It does not quantify every possible encryption or verification workload.

Nonce safety assumes intact durable counter history and exclusive ownership. Restoring an earlier counter database while retaining a live key is unsupported and unsafe.

## Plaintext and authenticated metadata

The plaintext is canonical UTF-8 JSON containing exactly `amount` and `note`.

- `amount` is an exact integer from 1 through 100.
- `note` is a UTF-8-encodable Unicode string.
- The complete serialized plaintext, including JSON structure and escaping, is limited to **65,536 bytes (64 KiB)**.
- Ciphertext including the attached GCM tag is limited to 65,552 bytes.

Canonical encoding uses sorted keys, compact separators, UTF-8, ordinary JSON escaping and disabled non-finite numeric output. Identity strings retain their exact values without Unicode normalization.

The manual sealed authenticated additional data (AAD) contains the following fields.

| Fields | Binding |
|---|---|
| `version` | Integer 1 |
| `namespace`, `generation` | Durable configuration identity |
| `work_id`, `subject`, `scope`, `tool`, `call_id` | Frozen approval |
| `recipient` | `local-synthetic-ledger-v1` |
| `args_digest` | SHA-256 of canonical approved amount arguments |
| `epoch` | Approved durable epoch |
| `policy_digest` | SHA-256 of canonical `{"policy": approved_policy}` |
| `manual_policy` | `manual-owner-epoch-aes256gcm-v1` |
| `token_id` | Exact issued CFA token identity |
| `permit_digest` | SHA-256 of the serialized signed CFA permit |
| `expires_at` | Exact signed permit expiry |
| `ref` | Fresh 256-bit opaque reference |

The existing CFA payload digest separately binds owner identity, approval and amount.

The reference is authenticated before encryption. The envelope commitment is calculated afterward as SHA-256 over `sealed-envelope-v1`, a zero byte and the nonce, AAD and ciphertext in that order. Each component has an unsigned eight-byte big-endian length prefix.

The database stores the commitment alongside the envelope. The registered host grant independently retains the expected commitment. Editing the database and recomputing its public digest cannot update the host-held value.

[Risk mode](RISK.md) additionally binds the accepted observation and freshness policy.

## Confidentiality boundary

The envelope table stores the reference, work identity, epoch, nonce, authenticated metadata, ciphertext with tag and commitment.

The synthetic note enters through trusted issuance. It is excluded from Relay arguments, CFA payloads, persisted AAD, receiver rows and final results. No plaintext note digest is stored.

The approved amount remains observable in the receiver. Its small domain and public argument digest preclude an amount-confidentiality claim. Envelope lengths, references and authenticated metadata are observable.

The native subscriber test checks captured events for a unique synthetic note sentinel while confirming that tool and reference data are visible. This evidence covers the exercised event path. It cannot establish secrecy across arbitrary middleware, telemetry or hostile instrumentation.

Use synthetic data exclusively.

## Final admission

Initial validation rejects malformed reference arguments before entering Relay. The native `nemo_relay.tools.execute` callback independently checks the actual final arguments after request and execution middleware.

The wrapper holds its lock during synchronous host operations and releases it across the native Relay await.

Inside the durable owner writer, protected verification follows exact work, epoch, CFA signature and issuance checks and precedes CFA consumption.

1. Require the current host key, exact registered grant, approval and final reference.
2. Recheck the durable epoch.
3. Read the persistent envelope by reference and approved work ID.
4. Validate identity, epoch, nonce and ciphertext bounds.
5. Reconstruct canonical AAD from trusted approval and signed permit.
6. Verify both stored and host-retained commitments.
7. Authenticate and decrypt using native AES-GCM.
8. Require canonical plaintext containing the exact approved integer and a valid bounded note.

Only literal `True` permits consumption. Verification failure prevents consumption. Unexpected exceptions propagate through the transaction boundary.

The private verification path is restricted to synchronous local cryptographic operations and database reads. It performs no external effect or independent transaction control.

After durable admission, the original receiver appends the approved synthetic integer. Relay cannot override that amount. The decrypted note contributes no receiver fields.

## Failure semantics

| Condition | Consequence |
|---|---|
| Invalid payload before reservation | No nonce reservation |
| Failure after reservation | Reservation remains spent |
| CFA issuance without envelope publication | No registered sealed capability |
| Wrong reference, altered envelope or authentication failure | No CFA consumption |
| Revoked or expired authority | Admission denied |
| Rotation before admission | Earlier capability denied |
| Failure after CFA consumption | No second consumption |
| Failed owner marker or receiver insertion | Recovery can remain `UNKNOWN` |
| Exact receipt with consumed authority | `COMMITTED` |
| Lost response | Passive historical lookup |

An unused earlier token can remain recorded as issued after rotation. It lacks the current epoch, key and registered capability required for sealed execution.

Rotation cannot undo an admitted effect. The wrapper serializes rotation and its own final append. Historical receipt recovery remains available through the durable interface.

## Test coverage and limits

The tests exercise native rewrites, repeated continuations, threaded admission contention, captured subscriber events and independent SQLite queries.

They also cover authenticated metadata, envelope commitments, altered ciphertext and tags, wrong keys, authenticated malformed plaintext, Unicode and size limits, durable reservation ordering, counter exhaustion, rotation failures, replay, revocation, expiry, protected reopen and missing tables.

The experiment assumes one trusted process and exclusively controlled current files. Python private attributes do not provide process isolation.

There is no joint rollback protection, distributed transaction, remote authentication protocol, cross-process sealed ownership, restart key recovery or secure-erasure guarantee.

