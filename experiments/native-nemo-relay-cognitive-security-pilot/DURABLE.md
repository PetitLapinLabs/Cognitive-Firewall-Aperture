# Durable synthetic Relay boundary

`durable_boundary.py` extends final-effect authorization with persistent work reservations, independently verifiable receiver receipts and passive recovery.

The objective is at most one admitted receiver append per logical occurrence across independent plain owner instances and ordinary restarts using the retained configuration and current database files. Uncertain admission can permanently prevent completion.

## Verification

The durable tests are included in both verified 138/138 native suite runs. See [README.md](README.md) for the exact Windows environment, wheel hashes and complete reproduction commands.

Run the durable suite separately with the following command.

    .\.venv\Scripts\python.exe -B -m unittest -v test_durable_boundary

## Trusted configuration

The host retains five configuration values outside the databases.

| Field | Purpose |
|---|---|
| `directory` | Existing local directory containing the dedicated database paths |
| `namespace` | Logical owner identity |
| `generation` | Identity of this provisioned file set |
| `secret` | High-entropy CFA signing secret |
| `mode` | Exact `Mode` enum member, defaulting to `Mode.PLAIN` |

Use `Owner.create` for plain mode, `SealedOwner.create` with `Mode.SEALED` for manual sealed operation, or `RiskOwner.create` with `Mode.RISK` for signed risk enforcement.

For fresh plain provisioning, the host can construct the configuration as follows.

    from pathlib import Path
    import secrets
    import uuid

    from durable_boundary import Config, Owner

    config = Config(
        directory=Path("existing-scratch-directory"),
        namespace="fixture-owner",
        generation=uuid.uuid4().hex,
        secret=secrets.token_hex(32),
    )
    owner = Owner.create(config)

Retain the exact configuration through a trusted host mechanism. The example does not implement configuration persistence.

Reopen an existing plain owner with `Owner.open(config)`. Never substitute `create` for a failed `open`.

## Persistent identity

| File | Contents |
|---|---|
| `durable-owner.sqlite` | Configuration identity, epoch, work reservations and admission markers |
| `durable-authority.sqlite` | Configuration identity and CFA lifecycle records |
| `durable-receiver.sqlite` | Configuration identity and synthetic effect receipts |

Provisioning obtains fresh paths exclusively, initializes the CFA schema and completes owner metadata last. Protected wrappers install mandatory tables during owner initialization.

Each database records its role, configured mode and a role-specific configuration fingerprint covering that mode. The trusted configuration selects admission policy. Database contents cannot select a less restrictive mode.

Open and admission check identity and required schema. Sealed and risk modes require `sealed_counter`, `sealed_envelope` and a current counter. Risk mode also requires `risk_state` and its singleton.

Missing files, required tables, incompatible identities and earlier schemas without the required mode metadata fail closed. There is no automatic migration, repair or fallback to plain admission.

Normal connections open existing SQLite files using `mode=rw` or `mode=ro`. Recovery avoids the CFA schema-initializing constructor.

The signing secret is not intentionally persisted in plaintext. Configuration fingerprints permit offline guesses against weak secrets, so the host must provide sufficient entropy.

These checks assume trusted directory management and current files. They cannot establish freshness against restored snapshots.

## Work identity and authorization

The permanent occurrence key is `(namespace, work_id)`. The host must assign a stable `work_id` before issuance and preserve it across retries, changed correlations and restarts.

A call ID is a separately reserved correlation value. Neither a new call ID nor an epoch change releases an existing work reservation.

    from durable_boundary import Approval
    from relay_boundary import Binding

    approval = Approval(
        work_id="work-001",
        binding=Binding(
            subject="fixture-subject",
            call_id="host-call-001",
            epoch=owner.epoch,
            amount=7,
        ),
    )
    permit = owner.issue(approval)

The frozen approval and exact serialized CFA permit bind the namespace, generation, work ID, subject, scope, tool, policy, call ID, epoch and approved arguments.

The amount must be an exact integer from 1 through 100. Booleans, floats, extra fields and other argument shapes are rejected.

The host supplies authority independently of Relay arguments and execution context. A different genuine signed token cannot replace the published grant.

## Native execution

The fixture registers the initial guard and invokes native execution through the owner.

    import nemo_relay
    from relay_boundary import initial_guard

    guard_name = "fixture_guard"
    nemo_relay.guardrails.register_tool_conditional_execution(
        guard_name, 10, initial_guard(approval.binding)
    )
    try:
        result = await owner.execute(
            permit, approval, {"amount": 7}
        )
    finally:
        nemo_relay.guardrails.deregister_tool_conditional_execution(
            guard_name
        )

The initial guard runs before request rewriting. The final callback receives the actual arguments supplied through `nemo_relay.tools.execute` and validates them against the host-captured approval and permit.

The receiver uses the validated immutable integer. It does not reread a mutable argument dictionary after authorization.

## Reservation and issuance

Issuance uses two owner transactions.

1. Acquire `BEGIN IMMEDIATE`, check the current epoch and commit a unique permanent `RESERVED` row.
2. Reacquire the owner writer and verify the exact reservation and epoch.
3. Construct the signed CFA token and record its independent `issued` lifecycle entry.
4. Publish the exact serialized token and token ID in the owner row as `ISSUED`, then commit.

An interrupted issuance can strand a reservation or leave an unpublished CFA token. Neither condition authorizes reissuance. Admission requires the exact published grant.

## Admission and revocation

The owner SQLite writer serializes admission, epoch advancement and owner-mediated revocation across independent instances.

While holding `BEGIN IMMEDIATE` on owner metadata, admission performs the following checks and transitions.

1. Verify database identity, configured mode and required schema.
2. Validate the actual final arguments and immutable approval against the current epoch.
3. Require the exact published work digest, call ID and serialized permit.
4. Require CFA `issued` status and validate the signature, expiry, key, subject, tool, intent, policies and payload digest.
5. In protected modes, require successful verification by the original private host capability.
6. Commit the independent CFA transition from `issued` to `consumed`.
7. Change the exact owner row from `ISSUED` to `UNKNOWN` and commit.

The confirmed owner marker completes local admission before receiver invocation. CFA consumption is already irreversible through this adapter.

The durable lifecycle store uses existing-file connections and CFA's supplied expiry and status helpers. Its conditional SQL transition requires `issued`. Other lifecycle states cannot authorize consumption.

Revocation or epoch advancement ordered before admission can prevent an effect. Later changes cannot cancel an already admitted operation.

CFA expiry uses its existing clock and lifecycle behavior. The adapter assumes exclusive control of lifecycle writes.

## Receiver commitment

The separate receiver database stores the synthetic effect and its receipt in one row.

The receiver primary key is `(namespace, work_id)`. The token ID has an additional uniqueness constraint. Each row contains the namespace, work ID, approval digest, original token ID, call ID and amount.

A successful receiver transaction requires exactly one inserted row, matching receiver identity and an exact physical readback before commit. An ignored insertion or mismatched readback raises `Conflict` and rolls back that receiver transaction.

The owner marker remains `UNKNOWN` even after successful receiver commitment. The exact committed receiver row supplies positive completion evidence.

## Passive recovery

With the retained configuration and original approval, a host can inspect a previous operation.

    reopened = Owner.open(config)
    outcome = reopened.recover(approval, permit)

    if outcome.state == "COMMITTED":
        receipt = outcome.receipt

Recovery verifies the original published HMAC using CFA's canonical payload and signing helpers with a constant-time comparison. This historical check also applies when the optional permit is omitted. Supplying the permit additionally requires exact serialized-grant equality.

Recovery checks historical identity without requesting renewed admission. An exact receipt can remain recoverable after expiry or epoch advancement.

| Durable observation | Recovery result |
|---|---|
| Exact receipt and consumed authority | `COMMITTED` with original receipt |
| Reservation without published grant | `UNKNOWN` |
| Consumption without completed owner admission or receipt | `UNKNOWN` |
| Admission marker without receipt | `UNKNOWN` |
| Stored revocation without admission | `REVOKED` |
| Stored expiry without admission | `EXPIRED` |
| Issued or otherwise inconclusive state without receipt | `UNKNOWN` |
| Missing work or inconsistent approval, permit or receipt | `Conflict` |

Recovery uses independent read-only connections. It never invokes Relay, records expiry, issues or consumes authority, or inserts an effect.

The reads span separate database snapshots and are not linearizable. Concurrent changes can produce uncertainty or a conflict. If concurrency is suspected, repeat only the passive read.

**`UNKNOWN` never authorizes execution retry.** A missing receipt or unsuccessful callback does not establish that an earlier or concurrent effect is absent.

Protected configurations can reopen a correctly configured durable owner for passive recovery. That owner lacks the original live capability required for protected admission.

## Failure boundaries

| Interruption | Consequence |
|---|---|
| After reservation, before token creation | Permanent reservation blocks reissuance |
| After CFA issuance, before publication | Unpublished token fails admission |
| After CFA consumption, before marker commit | Consumption blocks replay |
| After marker commit, before receiver insertion | Admission remains spent |
| After receiver commit, before acknowledgement | Passive exact recovery can establish completion |

Tests exercise native rewrites, repeated continuations, barrier-synchronized writer contention, independent owners, stale epochs, altered grants, incorrect configuration and missing schemas.

Controlled exceptions and SQLite triggers exercise marker failure, ignored insertion, altered readback and lost acknowledgement. Independent queries inspect owner, authority and receiver rows. These simulations do not measure power-loss durability.

## Limits

The safety objective depends on consistent host-assigned work identity, retained configuration, trusted code, ordinary SQLite locking and intact current files.

There is no joint transaction across the three databases, guaranteed completion, joint rollback protection, external freshness anchor or remote receiver trust.

A hostile host, arbitrary database replacement, secret compromise and restored snapshots fall outside the experiment. Protected encryption keys cannot be recovered after host restart.

See [SEALED.md](SEALED.md) and [RISK.md](RISK.md) for the additional protected admission requirements.

