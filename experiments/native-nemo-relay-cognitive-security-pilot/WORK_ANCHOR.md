# Independently retained synthetic work admission — historical opt-in baseline

> This document records the prior opt-in `SEALED` experiment at immutable commit [5f4611bf48c6234b4155aefa80f768772023ad97](https://github.com/PetitLapinLabs/Cognitive-Firewall-Aperture/tree/5f4611bf48c6234b4155aefa80f768772023ad97/experiments/native-nemo-relay-cognitive-security-pilot). Statements about `_append` as the physical invocation, optional enforcement and the 170-test command below describe that historical checkout only. The current protected mode uses the shared `_append` dispatch and `_insert_receipt` physical writer. For current results, provisioning, commands and limits see [MANDATORY_ANCHOR.md](MANDATORY_ANCHOR.md) and [README.md](README.md).

## Final verification

The work-anchor fixture adds 17 tests to the published 153-test nonce high-water baseline at immutable commit [`fba1ca482b856dd6b1dde2b264fad65250ed0355`](https://github.com/PetitLapinLabs/Cognitive-Firewall-Aperture/tree/fba1ca482b856dd6b1dde2b264fad65250ed0355/experiments/native-nemo-relay-cognitive-security-pilot).

Both native runs used Windows x64, CPython 3.13.14, NVIDIA NeMo Relay 1.0.1 and the existing five locked distributions.

| Run | Complete unittest result | Suite duration |
|---|---:|---:|
| Author | 170/170 passed | 42.466 s |
| Independent reproduction on the same PC | 170/170 passed | 52.698 s |

These durations cover the complete suite. They do not measure sidecar overhead. The earlier published 138-test v9 five-episode benchmark comparison and its recorded results remain unchanged.

## Scope

The fixture adds a separately retained SQLite store for synthetic work admission. Each claim launches a fresh Python child process. The only receiver effect remains the original synthetic SQLite amount row.

The trusted host provisions an empty, private anchor directory separately from the local owner directory. It retains the returned immutable configuration and supplies it explicitly to `AnchoredOwner.create`.

The anchor directory must be an existing canonical absolute directory. The two fixture directories must be disjoint. The database filename is fixed. Provisioning acquires the database exclusively and generates a separate 256-bit synthetic HMAC secret.

The child reads its pinned metadata and secret from the independently retained database. The trusted host holds the matching secret in memory. Neither the secret nor the request is supplied through command-line arguments or environment variables.

There is no network listener, remote service, shell command, production credential, external data, real money, external receiver or general ledger API.

## Native integration

`AnchoredOwner` inherits `SealedOwner.execute`, issuance, envelope verification, revocation, counter enforcement and manual rotation. Its protected owner mode remains `SEALED`.

The trusted host explicitly selects the anchored wrapper. Execution uses the existing native `nemo_relay.tools.execute` path. Relay arguments contain the opaque reference alone.

The final callback performs these steps in order.

1. Validate the exact final reference and retained grant.
2. Invoke the original durable `_admit` with `_check=(grant, ref)`.
3. Use the existing implementation to validate CFA authority, authenticate the AES-GCM envelope and enforce the live nonce counter.
4. Complete independent CFA consumption and commit the local `UNKNOWN` marker.
5. Check the returned receipt against the approved binding and pinned configuration.
6. Request one independently retained work admission.
7. Invoke the original `_append(receipt)` only after a correlated, authenticated `ALLOW`.

The existing CFA implementation remains responsible for token validation. The HMAC protocol uses authentication material separate from the CFA and AES keys.

The wrapper is host-only. Ordinary `SealedOwner` construction and direct use of private interfaces can bypass the anchor outside the intended wrapper trust boundary. Python object privacy provides no isolation.

Mandatory anchored enforcement is a future stage. This fixture introduces neither a mandatory anchored owner mode nor `RiskOwner` integration.

## Retention and ordering

The permanent admission identity is `(namespace, work_id)`.

Generation is pinned as authority metadata and included in each claim. Epoch, token, call, binding digest and recipient are recorded with the original occurrence. Changing those fields cannot acquire another admission for the same work in the retained namespace.

The anchor serializes writers with `BEGIN IMMEDIATE` and uses SQLite `synchronous=FULL`. The first insertion records the original authenticated request digest, approved binding digest, request ID and positive revision.

The child commits the tombstone and closes the database before authenticating its acknowledgement. A duplicate receives an authenticated `DENY` with the original revision. The original tombstone remains unchanged.

There is no deletion, release, replacement, repair, reset or garbage-collection operation. The durable tombstone count is unbounded as distinct work identities accumulate.

The fixed child launches with isolated Python startup, disabled site initialization and disabled bytecode writes. Its executable and script paths are fixed when the trusted module loads. Its working directory selects the separately provisioned store.

Ordinary admission opens the existing database with SQLite `mode=rw`. Startup verification uses `mode=ro`. A missing database is never provisioned during admission.

Committed rows persist across fresh child invocations and child restarts through the retained database. The fixture does not demonstrate owner restart recovery or recovery of a discarded sealed key.

## Protocol

Each process handles one canonical JSON request and at most one canonical JSON response. EOF terminates each private pipe message. Normal encoded transfer is bounded to 8,192 bytes in each direction.

The protocol rejects duplicate keys, alternate canonical encodings, extra or missing fields, unexpected operations, floating-point numbers, invalid integer types, invalid identifiers and mismatched scope.

Fixture identifiers use printable ASCII with a maximum length of 128 characters. The protocol deliberately rejects owner identifiers outside that narrower fixture contract.

The authenticated request includes the following fields.

- Fixed domain, integer version and authority audience
- Anchor ID, namespace and generation
- Fixed `claim` operation and random 256-bit request ID
- Work ID and epoch
- Original approved binding digest
- Token ID, call ID and fixed recipient

The authenticated response covers the same scope, echoes the exact request ID and includes the SHA-256 digest of the complete canonical authenticated request, the verdict and a positive revision.

HMAC-SHA-256 uses separate request and response domains, an explicit version and a four-byte big-endian canonical-body length. MAC and digest comparisons use `hmac.compare_digest`.

Response freshness means correlation with the current randomly identified request and its exact digest. It provides no wall-clock freshness or time-based expiry guarantee.

The client bounds normal pipe transfer and child waiting, requires successful child exit and never automatically retries. These bounds provide no hard global process deadline, comprehensive resource limit or denial-of-service guarantee.

## Failure semantics

| Observation | Receiver invocation | Host behavior |
|---|---|---|
| Invalid reference or rejected local admission | None | Existing sealed checks apply |
| Authenticated, correlated `ALLOW` | Once | Continue after successful append |
| Authenticated duplicate `DENY` | None | Permit distinct fresh work |
| Missing, forged, malformed or uncorrelated response | None | Poison the wrapper and discard its key and grants |
| Child timeout or unsuccessful exit | None | Poison the wrapper and discard its key and grants |
| Uncertain append outcome | No automatic second invocation | Poison the wrapper and discard its key and grants |

The local `UNKNOWN` marker is committed before the independent claim. An unsuccessful or uncertain claim after local admission does not restore the consumed authority. Existing passive recovery can still report an exact committed receipt when one exists.

An anchor commit followed by a lost response can permanently spend admission without producing a receiver row. A failure between authenticated `ALLOW` and receiver commit can have the same consequence.

The design provides at-most-once work admission under its wrapper and retention assumptions. It does not guarantee delivery, eventual completion or atomic commitment across the three local databases and the independent anchor.

There is no compensating release.

## Native regression evidence

### Local owner and CFA restoration

The principal regression snapshots the owner and CFA authority databases after issuance and before consumption. The original live owner and its nonce high-water state are retained.

The experiment executes synthetic A through the native SDK, observes the original receiver invocation and independently verifies the physical receiver row.

It then restores only the owner and CFA authority snapshots. The separate anchor and receiver remain intact.

The exact grant and approval enter the native runtime again. The restored local state permits consumption, but the retained work tombstone denies another admission before a second receiver invocation.

An independent append observer distinguishes prevention from a receiver uniqueness violation. Independent physical inspection confirms that the original A remains the sole receiver row at that point.

A subsequent distinct B succeeds.

### Receiver restoration

A separate regression also restores the receiver database while retaining the anchor.

The independent observer records the original physical occurrence before restoration. After restoration removes the receiver row, the retained anchor prevents a second receiver invocation.

The prior physical observation remains evidence of the original occurrence. The fixture performs no reconstruction of the missing row.

### Lost authenticated response

The lost-response regression launches the real child and allows it to commit the admission. The trusted test host verifies the authenticated `ALLOW` and deliberately erases the response before normal client validation.

This is controlled response erasure in the test host. It does not simulate an actual pipe crash.

The regression verifies consumed local authority, the committed `UNKNOWN` marker, absence of receiver append, terminal wrapper poisoning and persistence of the admission tombstone. A fresh child process denies another claim for the same work.

## Trust and limitations

The fixture trusts the host, pinned executable and script, Python runtime, local operating system, filesystem semantics, directory ACLs, SQLite durability and independent retention of the anchor database and its configuration.

The host and child share synthetic HMAC authentication material. The anchor database contains that secret. Anyone able to read the database may obtain the shared authentication material. Either holder of the secret can produce valid authentication tags.

Provision the directories with suitable private ACLs before use. The fixture does not configure Windows ACLs or establish independent signer, administrator or physical storage trust.

Separate retention is an explicit operational assumption. A sibling directory alone cannot establish independent administrative control or physical separation.

The host must retain and pin the original authority configuration. Replacing the authority, restoring an earlier anchor database or deliberately reprovisioning a different authority defeats the retention assumption.

The rollback evidence covers selected local database restorations with the original live owner and intact anchor. Full-root restoration, anchor rollback or cloning, process-memory rollback, privileged compromise, arbitrary host code execution, malicious child replacement, key compromise, filesystem substitution races and Byzantine storage remain outside scope.

The nonce high-water guard retains its existing process-local scope. The extension introduces no cross-process sealed key persistence.

The synchronous child invocation blocks the native callback while admission is pending.

The fixture establishes no general distributed exactly-once guarantee, remote or cloud trust protocol, production security guarantee or protection against joint rollback.

## Reproduction

Run from the experiment directory containing `requirements-win-py313.lock` and the test modules.

Follow the [README installation instructions](README.md#reproduce-on-windows-x64) to create the Windows x64 CPython 3.13.14 environment and install the same five hash-pinned distributions from official PyPI or the verified offline wheelhouse. Keep the existing dependency lock and native SDK installation unchanged.

Run the focused work-anchor tests in PowerShell.

    .\.venv\Scripts\python.exe -B -m unittest -v test_work_anchor

Expected result: 17 passing tests.

Run the complete suite in a separate invocation.

    .\.venv\Scripts\python.exe -B -m unittest -v test_relay_boundary test_durable_boundary test_sealed_boundary test_risk_boundary test_benchmark test_nonce_highwater test_work_anchor

Expected result: 170 passing tests.

Run in isolation because Relay registrations are process-global. The tests use private temporary directories, synthetic authentication material, actual child Python processes, the existing native SDK and the original synthetic receiver.

The immutable 153-test baseline identifies the historical comparison point. Reproduction uses the complete current experiment directory and requires no separate patch or baseline checkout.
