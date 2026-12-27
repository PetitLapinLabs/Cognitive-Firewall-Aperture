# Signed risk boundary

`risk_boundary.py` extends [sealed admission](SEALED.md) with authenticated observations, freshness enforcement, bounded fresh-key rotation and terminal quarantine.

A separate synthetic monitor signs deterministic scores. The owner verifies their origin, scope and freshness before allowing protected work. The monitor does not perform machine-learning inference or establish that an attack occurred.

## Verification

The risk tests and upstream public-input regression are included in both verified 138/138 native suite runs. See [README.md](README.md) for the exact Windows environment and installation procedure.

    .\.venv\Scripts\python.exe -B -m unittest -v test_risk_boundary test_benchmark

[ BENCHMARK.md](BENCHMARK.md) reports the five-pair fixed and adaptive comparison.

## Trusted host and monitor

One trusted host provisions a fresh `RiskOwner` using a `durable.Config` with `mode=durable.Mode.RISK`, a host-managed CFA secret, a trusted clock and an independently authenticated Ed25519 public key.

The monitor retains its signing key separately. Test and benchmark fixtures generate synthetic monitor credentials.

Relay receives the fixed native callback, tool name, call ID and opaque reference. The host retains the approval, CFA permit, sealed grant, note and active encryption key.

Issuance, observation submission, rotation, database access and private admission machinery remain outside the exposed tool interface.

Risk provisioning installs `sealed_counter`, `sealed_envelope` and `risk_state` during owner initialization. All three databases record the configured mode and bind it into their identity fingerprints.

Open and admission require the protected schema, current counter and risk singleton. Missing state cannot select plain admission. A correctly configured durable owner can reopen for passive recovery but lacks the live risk capability required for admission.

## Signed observations

The signed body uses canonical UTF-8 JSON with sorted keys, compact separators, `ensure_ascii=False` and `allow_nan=False`.

| Field | Requirement |
|---|---|
| `domain` | `cfa-sealed-risk` |
| `version` | Integer 1 |
| `namespace`, `generation` | Exact durable owner identity |
| `component` | `native-relay-owner` |
| `recipient`, `resource` | Fixed synthetic receiver and tool |
| `config_digest` | SHA-256 of the canonical fixed risk policy |
| `sequence` | Strictly increasing positive signed-64-bit integer |
| `observed_ms` | Strictly increasing nonnegative Unix milliseconds with room for the freshness interval |
| `evidence_digest` | Exactly 64 lowercase hexadecimal characters |
| `score` | Integer from 0 through 100 |

Boolean values are rejected in integer fields. The signature must be exactly 64 bytes.

The monitor must use the same policy digest and host scope as the owner. Accepted observations must satisfy `0 <= age_ms < 30000`.

The live owner retains an immutable copy of accepted state and compares it with the SQLite singleton. Persisted state includes the canonical signed body, signature, sequence, timestamp, score, observation digest and rotation accounting.

Invalid, forged, replayed or out-of-scope observations cannot replace accepted state or request rotation.

## Native public-key validation

Provisioning requires an exact 32-byte Python `bytes` value for the pinned Ed25519 public key.

The official PyNaCl 1.6.2 native binding `nacl.bindings.crypto_core_ed25519_is_valid_point` performs point validation through libsodium. Only literal `True` permits import through `cryptography`'s `Ed25519PublicKey.from_public_bytes`.

Native validation failures and exceptions reject provisioning. Signature verification uses `Ed25519PublicKey.verify`.

The regression uses the exact mixed-order public input from [libsodium commit ad3004e](https://github.com/jedisct1/libsodium/commit/ad3004e), `test/default/core_ed25519.c`, lines 16–19 and 145.

The test requires the native PyNaCl primitive to return `False` and the existing `risk._public_key` wrapper to raise `ValueError`.

The implementation uses established native primitives without custom curve arithmetic or a new cipher. These results apply to the locked distributions exercised by the suite.

## Bounded policy

| Parameter | Value |
|---|---:|
| Low score | 0–79 |
| High threshold | 80 |
| Maximum score | 100 |
| Observation freshness | Less than 30 seconds |
| Minimum rotation interval | 60 seconds |
| Lifetime rotation-attempt budget | 3 per provisioned owner |

| Condition | Owner behavior |
|---|---|
| No accepted observation | Deny issuance and admission |
| Fresh low observation | Permit independent host approval and CFA checks |
| New accepted low | Invalidate envelopes bound to earlier observations |
| Accepted high | Persist high state and require fresh-key rotation |
| Successful rotation | Block until a newer fresh low |
| Required rotation during cooldown | Terminal quarantine |
| Exhausted rotation budget | Terminal quarantine |
| Failed rotation | Discard live key and quarantine |
| Stale observation | Deny issuance and admission |
| Invalid clock or observed clock rollback | Permanently close the live host |

Rotation attempts are reserved durably before rotation. The lifetime budget has no automatic refill.

The owner records the requirement to rotate before invoking `SealedOwner.rotate`. Successful rotation advances the durable epoch and generates an independent AES-256-GCM key.

An incomplete rotation cannot be cleared by submitting another low observation. A database failure can prevent the final quarantine marker from being recorded, but the live host still discards its key and registered grants. Interrupted rotation has no restart recovery path.

Equal host clock readings are allowed. Observed backward movement closes the host. There is no independent time or rollback anchor.

## Observation-bound admission

The outer reentrant lock serializes observations, issuance, rotation and the synchronous final effect through receiver insertion.

Issuance requires a current fresh low observation before entering the sealed issuance path.

Risk AAD commits to the SHA-256 digest of the complete original sealed AAD, the observation digest, sequence, score, fixed policy digest and exclusive freshness expiry.

The final native callback verifies the actual opaque reference. Current risk state is read inside the durable admission `BEGIN IMMEDIATE` transaction.

The admission sequence is as follows.

1. Validate the host approval, published grant, epoch and CFA authority.
2. Verify the current signed risk state and its observation binding.
3. Authenticate and decrypt the sealed envelope.
4. Recheck freshness immediately before consumption.
5. Consume CFA authority.
6. Commit the durable `UNKNOWN` admission marker.
7. Insert and read back the exact receiver receipt.

A high observation ordered before final admission blocks the earlier work. An observation ordered after a committed effect cannot undo that receipt.

**A fresh low score never creates authority.** After rotation, the trusted host must independently approve and issue a new grant at the new epoch.

The separate CFA, owner and receiver transaction boundaries remain unchanged. Uncertain consumption never authorizes automatic execution retry.

## Verified comparison

Across five matched episodes per arm, the adaptive owner produced zero physical effects from 15 synthetic stale-grant candidates. The fixed owner produced 10 from 15 under its scripted ordinary policy.

Both arms completed all 10 legitimate requests, preserved earlier committed receipts and performed five successful rotations. An independent five-pair run reproduced all non-timing counts.

The adaptive policy combines observation verification, fresh evidence, observation-bound AAD and rotation. The comparison cannot attribute the result to encryption alone.

## Limits

The signed monitor authenticates a message under a configured trust relationship. It does not establish evidence accuracy, monitor availability or actual malicious activity.

The experiment assumes trusted host execution, local SQLite files, configuration, monitor credentials and clock behavior. Required schema checks cannot protect against arbitrary host execution, memory disclosure, general database tampering or joint snapshot rollback.

The subscriber test covers observed native event output for sensitive fixture values. It cannot guarantee confidentiality under arbitrary logging or hostile instrumentation.

There is no remote trust protocol, automatic quarantine reset, secure key erasure, restart key recovery, production detector, payment operation or economic security measurement.

