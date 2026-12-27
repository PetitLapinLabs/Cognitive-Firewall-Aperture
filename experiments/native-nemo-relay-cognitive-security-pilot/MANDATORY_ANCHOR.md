# Mandatory anchored sealed Relay mode

## Status

Baseline `5f4611bf` has an independently reported result of **170/170 passing**.

The mandatory-mode implementation was authored with GPT-6.3 Astra and the exact native candidate was independently reviewed on the same Windows PC. The author passed 33/33 focused tests in 42.187 s. An independent full regression passed **186/186** tests in 111.079 s with 27 allowlisted file hashes unchanged. The author's full-suite rerun was deferred due to memory pressure. No new benchmark or production assurance is claimed.

## Provisioning

`Mode.ANCHORED_SEALED` is a distinct durable identity. The trusted host independently provisions the retained store using the existing `work_anchor.provision` API.

The local and retained directories must already exist and be disjoint. The retained directory must be canonical and absolute.

The host supplies the resulting frozen `AnchorConfig` through both `Config.anchor_config` and the existing `AnchoredOwner.create(..., anchor_config=...)` argument. Both must match.

Only `AnchoredOwner.create` provisions a live anchored host. Provisioning verifies the existing retained store before allocating local database files.

`Owner.open` checks the configured retained store and all local identities. An anchored reopen provides passive recovery. It cannot recreate the live sealed key, issue grants, advance the epoch, revoke grants or dispatch effects through the ordinary owner API.

Ordinary modes reject anchor configuration. Existing plain, sealed and risk fingerprint and work-digest framing remain unchanged. The historical opt-in SEALED+anchor configuration requires fresh protected provisioning; there is no store migration or upgrade.

## Durable binding

The mandatory pin includes the protocol domain and version, audience, anchor ID, namespace, generation, recipient, canonical retained directory and a domain-separated SHA-256 fingerprint of the anchor secret.

The local databases contain no plaintext anchor secret. The independently provisioned retained store continues to hold its existing credentials.

The pin contributes to all three local identity fingerprints and the anchored approval digest. The owner additionally requires an exact `anchor_pin` singleton with the expected schema and canonical content.

Missing, malformed and mismatched pins fail closed. Opening and admission never initialize or repair the retained store.

## Dispatch

The native entry point remains the inherited `SealedOwner.execute` implementation using `nemo_relay.tools.execute`. Relay receives the opaque operation reference.

The shared `Owner._append` selects mandatory dispatch from the durable configuration. The anchored subclass no longer implements a separate admission sequence.

The physical synthetic receiver operation is `Owner._insert_receipt`. Receiver invocation counters observe that operation.

For anchored work, the host holds the sealed lock throughout admission and dispatch.

1. Validate the retained grant, approval, reference, authenticated envelope, nonce counter and durable mode.
2. Commit CFA consumption and the local `UNKNOWN` marker.
3. Recheck the owner identity, mandatory pin, current epoch and counter, original approval digest, exact receipt, committed work row and consumed CFA status.
4. Verify the configured retained store and receiver identity.
5. Submit one claim through the unchanged authenticated work-anchor child.
6. Invoke the physical receiver only after an exact authenticated `ALLOW`.

An authenticated `DENY` returns `False`. Local consumption remains permanent. The host remains available for distinct fresh work.

An unavailable anchor, ambiguous verdict, lost response or receiver fault closes the active key and clears live grants. There is no automatic resend, release or compensating issuance.

The existing child continues to enforce the stable `(namespace, work_id)` fence. Changing the token, call, epoch or binding does not create another opportunity for the same retained work identity.

## Recovery and rollback

Recovery reports an exact existing local receipt as `COMMITTED`. Consumed work without a matching local receipt remains `UNKNOWN`.

Restoring the owner, CFA and receiver snapshots can restore earlier local records. A retained tombstone still denies another physical invocation for the same work.

An authenticated denial following rollback does not establish whether a historical receiver receipt survived. The implementation makes no exactly-once completion or availability guarantee.

## Verification

Use the current checkout directly; no patch application is required. Follow the pinned Windows x64 CPython 3.13.14 and native NeMo Relay 1.0.1 setup instructions in [README.md](README.md#reproduce-on-windows-x64).

Run the focused suite:

    .\.venv\Scripts\python.exe -B -m unittest -v test_work_anchor test_mandatory_anchor

Expected 33 passing tests: 17 adapted work-anchor regressions and 16 new mandatory-mode regressions.

Run the full native suite in a separate invocation:

    .\.venv\Scripts\python.exe -B -m unittest -v test_relay_boundary test_durable_boundary test_sealed_boundary test_risk_boundary test_benchmark test_nonce_highwater test_work_anchor test_mandatory_anchor

Independent result: 186 passing tests (111.079 s). The physical insertion spy counts actual calls to `_insert_receipt`, not a uniqueness error or returned receipt. The new regressions exercise provisioning, durable fingerprints, passive reopening, ordinary API rejection, retained-store replacement, malformed pins, inherited dispatch, restoration of local owner/CFA/receiver snapshots, duplicate denial, response loss and receiver faults. A distinct fresh operation still succeeds after authenticated duplicate denial. Lost or ambiguous acknowledgements preserve uncertainty rather than authorizing another send.

All 27 allowlisted source, documentation and data files were verified unchanged before and after the independent run. These documentation corrections made after that run did not change tested source.

## Scope

This is a same-PC synthetic fixture with a trusted host, independently retained anchor storage and a fixed local SQLite receiver.

The existing `work_anchor.py` HMAC child, `authority.py` and `LICENSE` remain unchanged. No new dependencies are introduced.

The model excludes hostile host code, arbitrary private-method invocation, raw database tampering, rollback of the retained anchor together with the local root, and replacement by a clone with identical credentials.

There is no RiskOwner integration, production deployment, financial operation, customer operation or network endpoint.
