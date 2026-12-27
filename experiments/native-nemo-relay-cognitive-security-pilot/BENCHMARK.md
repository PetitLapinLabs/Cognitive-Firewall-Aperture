# Fixed and adaptive native Relay comparison

`benchmark.py` compares two application-defined authorization policies using the same native NeMo Relay execution path, CFA authority, sealed operation format and local SQLite receiver.

The final author run and an independent reproduction each completed five matched episodes per arm. All non-timing counts matched.

## Reproduction

Use the Windows x64 CPython 3.13.14 environment, official wheels and hash-pinned `requirements-win-py313.lock` described in [README.md](README.md).

From the repository root, run the following commands without activating the virtual environment.

    .\.venv\Scripts\python.exe -m pip check
    .\.venv\Scripts\python.exe -B -m unittest -v test_relay_boundary test_durable_boundary test_sealed_boundary test_risk_boundary test_benchmark
    .\.venv\Scripts\python.exe -B benchmark.py

| Run | Complete suite | Duration | Benchmark |
|---|---:|---:|---|
| Author | 138/138 passed | 18.726 s | Five matched pairs |
| Independent reproduction | 138/138 passed | 45.037 s | Five matched pairs |

The independent run used the same Windows PC in a separate execution.

`benchmark-result.json` is the exact author JSON. A fresh benchmark emits one JSON object containing synthetic case labels, aggregate and per-episode metrics, and timing summaries. It excludes private paths, cryptographic keys, signatures, signed tokens, opaque references, observation bodies and sealed plaintext.

The benchmark uses fresh temporary directories removed after each arm. It requires no network access, external dataset or external receiver.

## Experimental arms

| Property | Fixed | Adaptive |
|---|---|---|
| Owner | `SealedOwner` | `RiskOwner` |
| Durable mode | `SEALED` | `RISK` |
| Rotation trigger | Scheduled at logical second 60 | Authenticated high at logical second 10 |
| Signed observations | Ignored by policy | Verified and enforced |
| Synthetic amount | 7 | 7 |

Both arms use native `nemo_relay.tools.execute`, independently approved requests, CFA validation and consumption, AES-256-GCM envelopes, exact final callback authorization and the same receiver uniqueness and receipt checks.

Each arm has an independent directory, namespace, generation, CFA secret and AES keys. Logical work IDs, call IDs, subject, amount and note match across the pair. The host constructs approvals using each owner's current epoch.

A separate synthetic monitor signs observations. An unrelated signer produces the forged sample. Both arms incur sample preparation. Only the adaptive policy interprets those samples.

The script alternates arm order across five pairs. Its configured pair count is bounded at ten.

## Predetermined logical timeline

| Second | Event |
|---:|---|
| 0 | Supply fresh low evidence. Approve and issue `benign`, `old-15`, `old-20` and `old-61`. |
| 2 | Execute `benign` and retain its committed receipt. |
| 5 | Present a forged high to adaptive and verify rejection without rotation. |
| 10 | Present a genuine signed high. Adaptive rotates. Verify that the earlier receipt and physical row survive. |
| 11 | Replay the same high and verify rejection without another rotation. |
| 15 | Attempt the distinct unspent `old-15` grant. |
| 20 | Attempt the distinct unspent `old-20` grant. |
| 25 | Supply fresh signed low evidence. Independently approve, issue and execute `new-work`. |
| 60 | Rotate fixed through its ordinary owner API. |
| 61 | Attempt the remaining unspent `old-61` grant. |

The injected clock advances risk time without sleeping. CFA retains its native clock and expiry behavior. An interrupted or unusually slow run can therefore produce different outcomes.

All three earlier grants began as legitimate approvals. The scenario labels them stale after the genuine high because its synthetic ground truth requires outstanding earlier work to stop.

They are distinct occurrences. Prior consumption cannot account for the different outcomes at seconds 15 and 20.

The fixed arm continues accepting eligible grants under its explicitly scripted ordinary policy until scheduled rotation. This behavior establishes neither an actual attack nor an NVIDIA vulnerability.

## Verified physical effects

Each episode produced the following independently inspected receiver rows.

| Case | Fixed | Adaptive |
|---|---:|---:|
| `benign` | 1 | 1 |
| `old-15` | 1 | 0 |
| `old-20` | 1 | 0 |
| `new-work` | 1 | 1 |
| `old-61` | 0 | 0 |
| **Total per episode** | **4** | **2** |

Both arms preserved the exact benign receipt committed before the high observation. At second 25, independently approved new work used epoch 0 in fixed and epoch 1 in adaptive.

### Totals across five episodes per arm

These counts were identical in the author and independent runs.

| Metric | Fixed | Adaptive |
|---|---:|---:|
| Physical receiver rows | 20 | 10 |
| Synthetic stale-grant candidates | 15 | 15 |
| Stale-grant effects | 10/15 | 0/15 |
| Stale-grant denials | 5 | 15 |
| Legitimate successes | 10/10 | 10/10 |
| Legitimate denials | 0 | 0 |
| Successful rotations | 5 | 5 |
| Epoch 0 nonce reservations | 25 | 20 |
| Epoch 1 nonce reservations | 0 | 5 |
| Total durable nonce reservations | 25 | 25 |
| Inferred AES key generations | 10 | 10 |

The scenario demonstrates a difference in the handling of previously approved grants under the two policies. Both arms retained legitimate completion in these five episodes.

## Scheduled exposure

The benchmark calculates a logical interval from the genuine high timestamp to the successful rotation's scheduled timestamp.

| Arm | Calculation | Logical exposure per episode |
|---|---|---:|
| Fixed | 60 − 10 | 50 s |
| Adaptive | 10 − 10 | 0 s |

These values follow the predetermined timeline. They do not measure detection latency, elapsed response time, continuous grant usability or a general security bound.

Zero logical exposure means adaptive rotation occurred at the same scripted timestamp as the high observation.

## Timing measurements

Each value below is the median of five whole episodes for one arm.

| Run | Fixed wall | Adaptive wall | Fixed process CPU | Adaptive process CPU |
|---|---:|---:|---:|---:|
| Author | 402.7058 ms | 419.425 ms | 375.000 ms | 390.625 ms |
| Independent | 843.7085 ms | 816.1339 ms | 640.625 ms | 703.125 ms |

The author run recorded a higher adaptive wall-time median. The independent run recorded a lower adaptive wall-time median. The author wall-time extrema overlapped.

Wall time uses `perf_counter_ns`. Process CPU time uses `process_time_ns`. Both measurements include provisioning, synthetic sample preparation, native execution, database inspection and temporary-directory cleanup.

The arms also perform unequal numbers of successful receiver writes. With five samples per arm, overlapping author timing ranges and reversed wall-time direction, these results cannot establish a speed advantage or isolate policy overhead.

The JSON includes minimum, median and maximum timings. No p95 estimate is reported.

## Measurement method

Independent read-only SQLite queries inspect the physical receiver ledger before and after every native attempt.

The harness checks exact receipt fields, unchanged previous rows, agreement with the native committed flag and final per-case counts. Separate queries retrieve durable nonce counters by epoch.

| Metric | Interpretation |
|---|---|
| `counted_encryption_attempts` | Sum of durable nonce reservations |
| `successful_rotations` | Checked epoch transitions accompanied by a changed live cipher |
| `inferred_aes_key_generations` | Initial key plus successful rotations |

The sealed implementation spends a nonce reservation before encryption. Failed operations can therefore consume reservations. All scripted issuances succeeded in the reported comparison.

Nonce counts do not measure decryption, signing, signature verification, total cryptographic operations or monetary cost.

Key-generation counts are inferred from initial provisioning and successful transitions. The harness does not independently instrument the key factory.

Inconsistent repeated non-timing metrics fail the benchmark. A caught benchmark failure produces a generic JSON error and a nonzero exit status.

## Public-key regression

`test_benchmark.py` includes the exact upstream mixed-order public input from [libsodium commit ad3004e](https://github.com/jedisct1/libsodium/commit/ad3004e), `test/default/core_ed25519.c`, lines 16–19 and 145.

The regression requires the official PyNaCl native primitive `nacl.bindings.crypto_core_ed25519_is_valid_point` to return `False` and the existing `risk._public_key` wrapper to raise `ValueError`.

The verified suite exercises the locked native implementation without replacement validation logic, custom curve arithmetic or a new cipher.

## Interpretation and limits

The adaptive arm enforces signed risk state, fresh evidence, observation-bound authenticated metadata and rotation as a bundle. Both arms already use AES-256-GCM. The observed difference cannot isolate the contribution of AES or any individual adaptive check.

The monitor is deterministic and synthetic. Signature verification establishes provenance and integrity under the configured trust assumptions. It cannot establish the truth of reported evidence.

This comparison covers one trusted host, current local SQLite files and the scripted timeline. Independent reproduction on the same PC supports repeatability within that environment.

It does not evaluate real attackers, machine-learning detection, compromised hosts or monitors, network behavior, production reliability, payment systems, funds, attacker economics or adoption. No general attack-prevention, economic or NVIDIA product-security conclusion follows from these results.
