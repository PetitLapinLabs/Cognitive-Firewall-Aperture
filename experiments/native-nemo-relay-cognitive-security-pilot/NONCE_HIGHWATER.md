# Live-epoch nonce high-water regression

## Verification status — v2

The current implementation adds a process-local nonce high-water check to the sealed owner and 15 regression tests to the published v9 suite.

Both complete runs used the same Windows x64, CPython 3.13.14 and native NVIDIA NeMo Relay 1.0.1 environment with the five distributions pinned in `requirements-win-py313.lock`.

| Run | Complete suite | Duration |
|---|---:|---:|
| Author | 153/153 passed | 21.404 s |
| Independent reproduction | 153/153 passed | 43.360 s |

The current suite retains the existing native paired benchmark regression.

The published v9 baseline contains 138 tests. Its original five-episode benchmark measurements and historical suite timings remain unchanged. The current suite durations do not measure nonce high-water overhead, and no new five-episode measurement is reported.

## Published baseline

| Property | Value |
|---|---|
| Public branch | `native-nemo-relay-cognitive-security-pilot` |
| Immutable commit | `42b16fa5759434a1147b119277be8c960c3107d4` |
| Experiment directory | `experiments/native-nemo-relay-cognitive-security-pilot` |
| Published suite | 138 tests |
| Additional current tests | 15 |
| Current suite | 153 tests |

The [original published v9 experiment](https://github.com/PetitLapinLabs/Cognitive-Firewall-Aperture/tree/42b16fa5759434a1147b119277be8c960c3107d4/experiments/native-nemo-relay-cognitive-security-pilot) identifies the exact source used for the baseline witness.

No `nonce.patch` is required or shipped. The current source already contains the implementation and regression tests.

## Reproduced baseline witness

The focused test was run against unchanged published v9 implementation files in a separate disposable source copy containing the additional `test_nonce_highwater.py` module.

| Run | Focused baseline result | Duration |
|---|---|---:|
| Author | One expected FAIL | 0.237 s |
| Independent reproduction | One expected FAIL | 0.434 s |

The expected failure is the explicit spy assertion

    BASELINE REGRESSION: same live cipher received nonce 1 twice

The fixture establishes that the original live cipher was presented with nonce 1 on two encryption attempts. It delegates the first attempt to the actual cipher and intercepts the second before a second AES delegation.

**No second AES encryption with the reused nonce occurs.**

The focused baseline results describe only this single selected regression. They make no claim about additional failures against the published source.

With the current implementation, the restored counter is rejected before a second cipher invocation and before another CFA authority token is created. No new physical effect occurs. The previously committed synthetic A remains the sole receiver row.

## Scope

The change protects nonce reservation within one trusted, live owner process whose original in-memory state remains intact.

The published implementation derives the next nonce from the owner SQLite counter. Restoring an earlier disposable owner database while retaining the same live cipher can make that counter disagree with encryption attempts already performed by the process.

The original documentation excluded database rollback. This change adds a narrower defensive invariant within that previously excluded scenario.

The invariant establishes continuity between the current durable nonce counter and reservations retained in the original live owner's memory. It makes no public vulnerability claim.

## Invariant

Each fresh live key has a process-local integer `_highwater`.

Fresh creation initializes it to zero. Successful rotation initializes the new live high-water value to zero only after generating a fresh AES-256-GCM key, successfully rotating the durable epoch and verifying the new epoch and its zero counter.

The high-water value represents nonce reservations made under the current live key. It remains contiguous with the durable counter during normal operation, including reservations whose subsequent issuance or encryption results are lost.

While the wrapper lock is held, every nonce reservation enters the existing owner writer and requires all of the following.

- The durable epoch is an exact integer matching the live epoch.
- Exactly one current counter row exists.
- Both selected values have exact integer types.
- The counter is within the configured attempt limit.
- The persisted counter equals the live high-water value.

Reservation advances memory before issuing the SQL update. It checks the conditional update and reads the counter back inside the writer.

The nonce becomes available to issuance only after normal exit from the existing FULL-synchronous transaction context.

The high-water value is never decremented to compensate for a failure. A reserved number remains consumed even when downstream work fails.

The existing 12-byte big-endian nonce representation and AES-256-GCM implementation are unchanged.

## Failure behavior

### Counter disagreement and reservation failure

A counter disagreement, invalid counter, failed reservation statement or uncertain reservation transaction outcome poisons the live owner. Poisoning discards the live cipher and clears all retained grants.

The reservation path closes the live key before another cipher invocation can occur.

The common writer guard uses a completion flag and `finally`, preserving the original exception. Known counter inconsistencies raise `durable.Conflict`.

The checks cover disagreement in either direction. A durable counter ahead of live memory is also inconsistent with the retained reservation history.

There is no automatic counter repair, automatic reopening, recovery of a poisoned key or public reset operation.

### Final admission and other guarded operations

The epoch accessor, revoke operation and rotation precondition also check agreement.

Final admission checks agreement inside the existing owner admission transaction, before authenticated decryption and CFA consumption, when execution reaches the counter guard.

A counter conflict detected there becomes a denied admission and permanently closes the live key.

Earlier authority, risk or schema rejection can deny final admission before the counter guard runs. Such a denial alone does not establish that counter agreement was checked or that the owner was poisoned.

Every nonce reservation performs the comparison. A counter disagreement poisons the owner whenever the guard is reached.

The risk owner inherits these checks through the sealed owner. No risk policy, durable owner, CFA or receiver implementation is changed.

### Normal attempt-cap exhaustion

Normal cap exhaustion is evaluated after a successfully checked writer has closed. It raises the existing `OverflowError` and preserves the current key, retained grants and high-water value.

Existing eligible grants can continue to use the same live key subject to the ordinary admission checks. No additional nonce can be reserved under that key once the cap is reached.

Manual rotation remains available. Successful rotation establishes a fresh key and a checked zero counter for the new epoch.

The owner never resets the counter to zero under the existing key.

### Failures after confirmed reservation

Failures after confirmed reservation continue to consume the reserved number.

These include CFA issuance failure, lost encryption results and envelope publication failure. Those downstream failures retain their existing behavior.

A missing downstream result does not justify allocating the same nonce again.

## Synthetic regression design

Every test provisions fresh temporary storage and disposable synthetic keys.

### Owner snapshot restoration with the same live cipher

The principal regression uses the SQLite backup API with idle connections.

1. Create the live owner at epoch zero and counter zero.
2. Take a backup of the owner SQLite database only.
3. Construct the distinct approvals needed for the test.
4. Issue synthetic A and delegate its first encryption to the actual cipher.
5. Execute A through the native Relay callback.
6. Verify the committed physical receiver row and consumed authority token.
7. Restore only the earlier owner SQLite backup while retaining the original live owner and cipher.
8. Attempt to issue the distinct, previously constructed approval B.

The authority and receiver databases remain untouched throughout restoration. No epoch accessor runs between the restore and issuance of B.

The nonce-only spy delegates the first encryption to the actual cipher. Every subsequent encryption attempt through that fixture raises before invoking AES.

The fixture retains no plaintext, AAD, ciphertext or key bytes as observation data.

On the published implementation, the spy observes nonce 1 a second time. The focused test reports its explicit baseline assertion only after checking both observed nonce values.

On the current implementation, the durable counter has returned to zero while the original live high-water value remains one. Reservation detects the mismatch under the owner writer.

The current regression requires all of the following.

- B is rejected before a second cipher invocation.
- No new CFA authority token is created for B.
- No new physical receiver effect occurs.
- The previously committed synthetic A remains the sole receiver row.
- The live cipher and retained grants are discarded.
- Subsequent protected operations cannot reopen the poisoned owner.

### Outstanding grant at final admission

A separate final-admission test preserves an intact outstanding grant in an earlier owner snapshot.

It checks that counter disagreement alone blocks consumption of that grant when admission reaches the counter guard.

This distinguishes the counter check from an earlier rejection caused by a missing grant or invalid authority.

### Additional coverage

The 15-test module also covers the following conditions.

- Forward counter disagreement.
- Revoke and rotation preconditions.
- A missing current counter.
- Failed and ignored SQL updates.
- Transaction failure on either side of commit.
- Post-reservation issuance failure.
- Legitimate attempt-cap exhaustion.
- Successful manual rotation.
- Failed key generation.
- Invalid new counters.
- Inherited risk-owner behavior.

The trusted transaction fixture deliberately raises immediately before or immediately after normal writer exit. Both outcomes must close the host without invoking encryption.

## Windows reproduction

Use the original locked Windows installation procedure in [README.md](README.md). Keep the current implementation and the published baseline in separate directories.

Use Windows x64, CPython 3.13.14 and the existing `requirements-win-py313.lock`. No additional dependency or patch file is needed.

### Prepare the disposable published baseline

Obtain the unchanged experiment files from the [immutable published v9 source](https://github.com/PetitLapinLabs/Cognitive-Firewall-Aperture/tree/42b16fa5759434a1147b119277be8c960c3107d4/experiments/native-nemo-relay-cognitive-security-pilot).

Keep the original published checkout untouched. Copy its experiment files into a separate scratch directory and add only the current `test_nonce_highwater.py` module.

The following PowerShell example assumes `$Published` identifies the original experiment directory and `$Current` identifies the current experiment directory. Adjust those two paths to match the local workspace.

    $Published = 'C:\relay-lab\published-v9'
    $Current = 'C:\relay-lab\current'
    $Baseline = Join-Path $env:TEMP (
        'relay-v9-witness-' + [guid]::NewGuid().ToString('N')
    )

    New-Item -ItemType Directory -Path $Baseline | Out-Null

    Get-ChildItem -LiteralPath $Published -Force |
        Where-Object {
            $_.Name -notin @('.venv', '__pycache__', '.git')
        } |
        Copy-Item -Destination $Baseline -Recurse

    Copy-Item -LiteralPath (
        Join-Path $Current 'test_nonce_highwater.py'
    ) -Destination $Baseline

    Get-FileHash -Algorithm SHA256 -LiteralPath @(
        (Join-Path $Published 'sealed_boundary.py'),
        (Join-Path $Baseline 'sealed_boundary.py')
    )

Confirm that the published and scratch `sealed_boundary.py` hashes agree. Do not copy the current implementation into the baseline directory.

### Install the locked baseline environment

Run the following commands inside the disposable baseline directory.

    Set-Location -LiteralPath $Baseline
    py -3.13 -m venv .venv
    .\.venv\Scripts\python.exe -B -c "import sys,struct,platform; assert sys.version_info[:3]==(3,13,14) and sys.platform=='win32' and struct.calcsize('P')==8 and platform.machine().upper() in ('AMD64','X86_64'); print(sys.version)"
    .\.venv\Scripts\python.exe -m pip install --require-hashes --only-binary=:all: -r requirements-win-py313.lock
    .\.venv\Scripts\python.exe -m pip check

The independent offline installation procedure in [README.md](README.md) can also be used with the unchanged lock file and exact wheel set.

Check that the imported implementation belongs to the disposable baseline directory.

    .\.venv\Scripts\python.exe -B -c "import sealed_boundary; print(sealed_boundary.__file__)"

### Run the focused published-source witness

    .\.venv\Scripts\python.exe -B -m unittest -v test_nonce_highwater.NonceHighwaterTests.test_owner_snapshot_restore_same_live_cipher

The expected result is one selected test and one `FAIL`, with the specific assertion

    BASELINE REGRESSION: same live cipher received nonce 1 twice

The expected nonzero exit status accompanies that assertion.

An import error, missing dependency, fixture failure, missing private attribute or unrelated exception is insufficient evidence.

The assertion records an intercepted second presentation of the same nonce to the original live cipher. The spy prevents a second AES encryption.

### Run the current implementation

Return to the current experiment directory.

    Set-Location -LiteralPath $Current

Create and check a fresh locked virtual environment there using the original [README.md installation instructions](README.md#reproduce-on-windows-x64).

Confirm that the current directory supplies the imported implementation.

    .\.venv\Scripts\python.exe -B -c "import sealed_boundary; print(sealed_boundary.__file__)"

Run the same focused regression.

    .\.venv\Scripts\python.exe -B -m unittest -v test_nonce_highwater.NonceHighwaterTests.test_owner_snapshot_restore_same_live_cipher

The expected current result is one passing test.

Run the complete additional module.

    .\.venv\Scripts\python.exe -B -m unittest -v test_nonce_highwater

The expected result is 15 passing tests.

Run the complete current suite in isolation.

    .\.venv\Scripts\python.exe -B -m unittest -v test_relay_boundary test_durable_boundary test_sealed_boundary test_risk_boundary test_benchmark test_nonce_highwater

The expected result is 153 passing tests. The command retains the existing five test modules and appends `test_nonce_highwater`.

The suite includes one native paired benchmark regression. A standalone five-episode benchmark run is separate from this verification.

## Acceptance criteria

- The unchanged published implementation produces the specific intercepted second-nonce assertion in the focused witness.
- The witness prevents a second AES delegation.
- The current implementation rejects restored-counter issuance before another cipher invocation and before creating another authority token.
- The original synthetic A remains the sole physical receiver effect.
- Outstanding grants cannot bypass a detected counter disagreement.
- Failed or ambiguous reservations permanently close the live key.
- Normal exhaustion preserves existing eligible grants and manual rotation.
- Successful rotation establishes a fresh key and a verified zero counter for the new epoch.
- Existing lost-encryption, publication, risk and receiver failure tests continue to pass.
- Passive reconciliation remains unchanged.
- The complete current suite passes all 153 tests.

## Limitations

The high-water value lives only in trusted process memory. Its protection depends on uninterrupted continuity of the original live owner, key and in-memory reservation history.

This change provides no general database rollback protection. It cannot establish continuity across process restart, memory rollback, process cloning, VM snapshot restoration, hostile in-process mutation, key export or independently reconstructed owners.

Joint rollback of the host and databases can restore agreement between stale memory and stale persistent state. A compromised host can invalidate the assumptions of the check.

The implementation assumes the existing trusted wrapper lock and owner writer semantics. It does not introduce coordination with arbitrary external database writers or make separate database transactions atomic.

Owner work-record rollback, CFA lifecycle or replay-state rollback, tombstone rollback and receiver ledger rollback retain their prior limitations. Passive receipt reconciliation remains unchanged and supplies no additional rollback protection.

The change does not authenticate database history. A restored database whose current epoch and counter still agree with live memory can contain other stale state that this invariant cannot detect.

Dropping Python references to the cipher and grants closes the wrapper. It provides no guarantee of physical key-byte zeroization.

The test spy is trusted fixture instrumentation. Cipher object identity is not used as a security invariant, preserving existing encryption-loss and authenticated-decryption test behavior.

The change introduces no new cipher or cryptographic primitive. The results establish bounded behavior in the tested local environment and make no claim of security certification, production readiness or general attack prevention.
