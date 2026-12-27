# NeMo Relay 1.0.1 and CFA final-effect authorization

A reproducible local experiment integrating native NVIDIA NeMo Relay middleware with the published Cognitive Firewall Aperture (CFA) authority implementation.

The experiment checks whether authorization still holds when a tool reaches its final effect, including after argument rewriting, repeated execution, revocation, key rotation, signed risk observations and selected local database restorations.

The only receiver effect is an SQLite `INSERT` into a temporary synthetic ledger. All amounts, notes, approvals, observations and authentication material are synthetic. Execution requires no external service, model, provider, payment system, real credentials, external data or real funds.

## Documentation

| Document | Scope |
|---|---|
| [DURABLE.md](DURABLE.md) | Persistent work identity, admission, receiver receipts and passive recovery |
| [SEALED.md](SEALED.md) | AES-256-GCM envelopes, durable nonce allocation and manual rotation |
| [NONCE_HIGHWATER.md](NONCE_HIGHWATER.md) | Live-epoch nonce continuity, intercepted baseline regression and failure behavior |
| [MANDATORY_ANCHOR.md](MANDATORY_ANCHOR.md) | Current mandatory anchored sealed identity, dispatch and independent native verification |
| [WORK_ANCHOR.md](WORK_ANCHOR.md) | Historical opt-in work admission experiment and retained child protocol |
| [RISK.md](RISK.md) | Signed observations, freshness, bounded rotation and quarantine |
| [BENCHMARK.md](BENCHMARK.md) | Published v9 five matched episodes per arm, independent reproduction and measurement limits |

## Final verification

### Current suite — mandatory anchored sealed mode

The frozen candidate was authored with GPT-6.3 Astra on Windows x64, CPython 3.13.14 and native NVIDIA NeMo Relay 1.0.1, using the unchanged five locked distributions. An independent static review found no functional bypass within the stated trusted-host and retained-anchor assumptions.

| Run | Unittest result | Suite duration |
|---|---:|---:|
| Author — focused anchor regressions | 33/33 passed | 42.187 s |
| Independent full native regression on the same PC | 186/186 passed | 111.079 s |

The 33 focused tests comprise 17 adapted work-anchor regressions and 16 new mandatory-mode regressions. The independent complete run covers the original plain, sealed, risk, nonce continuity and paired benchmark tests as well. All 27 allowlisted source, documentation and data files matched their pre-run hashes; this README and two documentation files were subsequently corrected without changing tested source. The author's full-suite rerun was deferred due to memory pressure, not reported as passing. Results measure test runs, not sidecar overhead or real attack economics.

### Historical 170-test opt-in work-anchor suite

The opt-in baseline is preserved at immutable commit [`5f4611bf48c6234b4155aefa80f768772023ad97`](https://github.com/PetitLapinLabs/Cognitive-Firewall-Aperture/tree/5f4611bf48c6234b4155aefa80f768772023ad97/experiments/native-nemo-relay-cognitive-security-pilot).

Both runs used the same Windows x64, CPython 3.13.14 and native NVIDIA NeMo Relay 1.0.1 environment with the five locked native and supporting distributions.

| Run | Unittest result | Suite duration |
|---|---:|---:|
| Author | 170/170 passed | 42.466 s |
| Independent reproduction | 170/170 passed | 52.698 s |

The independent reproduction was a separate run on the same Windows PC.

The historical suite added 17 work-anchor tests to the previously published 153-test nonce high-water suite. It retains one native paired benchmark regression.

These are complete suite measurements. No new five-episode benchmark measurement is reported. Differences between suite durations do not establish the overhead of the work-anchor sidecar or nonce high-water enforcement.

### Historical nonce high-water v2 suite

The previous 153-test baseline is preserved at immutable commit [`fba1ca482b856dd6b1dde2b264fad65250ed0355`](https://github.com/PetitLapinLabs/Cognitive-Firewall-Aperture/tree/fba1ca482b856dd6b1dde2b264fad65250ed0355/experiments/native-nemo-relay-cognitive-security-pilot).

| Run | Unittest result | Suite duration |
|---|---:|---:|
| Author | 153/153 passed | 21.404 s |
| Independent reproduction | 153/153 passed | 43.360 s |

That suite added 15 nonce high-water tests to the published 138-test baseline. Its results remain historical complete suite measurements.

### Published v9 baseline

The original published experiment is preserved at immutable commit [`42b16fa5759434a1147b119277be8c960c3107d4`](https://github.com/PetitLapinLabs/Cognitive-Firewall-Aperture/tree/42b16fa5759434a1147b119277be8c960c3107d4/experiments/native-nemo-relay-cognitive-security-pilot) on the public branch `native-nemo-relay-cognitive-security-pilot`.

Both baseline runs used Windows x64, CPython 3.13.14 and the five locked native and supporting distributions.

| Run | Unittest result | Suite duration | Benchmark |
|---|---:|---:|---|
| Author | 138/138 passed | 18.726 s | Five matched pairs |
| Independent reproduction | 138/138 passed | 45.037 s | Five matched pairs |

The independent reproduction was a separate run on the same Windows PC. All non-timing benchmark counts matched across runs. This establishes repeatability on that host, without establishing portability across machines or platforms.

The published benchmark results and historical timings remain unchanged.

### Owner snapshot regression

The focused nonce regression was independently reproduced against unchanged published v9 implementation files in a separate disposable source copy.

| Run | Published v9 focused witness | Duration |
|---|---|---:|
| Author | One expected FAIL | 0.237 s |
| Independent reproduction | One expected FAIL | 0.434 s |

The witness restores only an earlier owner SQLite backup while retaining the original live cipher. The authority and receiver databases remain untouched.

A nonce-only spy observes the same nonce on a second encryption attempt and intercepts that attempt before a second delegation to AES. No second encryption with the reused nonce occurs.

The current implementation denies the second issuance before another cipher invocation or creation of a new authority token. No new physical effect occurs. The previously committed synthetic A remains the sole receiver row.

See [NONCE_HIGHWATER.md](NONCE_HIGHWATER.md) for the precise invariant, expected assertion, reproduction procedure and limitations.

### Work-anchor rollback regression

The anchored fixture restores local owner and CFA authority databases from snapshots taken after issuance while retaining the original live owner and a separately provisioned anchor database.

After the first native execution commits a synthetic receiver row, an exact reattempt encounters the retained work tombstone before a second receiver invocation. Independent physical inspection confirms that the original row remains.

A separate receiver rollback case preserves the observation of the original physical effect. The retained anchor prevents another receiver invocation after restoration. The missing row is not reconstructed.

A lost-response test deliberately erases the authenticated response in the trusted test host after the real child commits. The admission remains spent, the local work remains `UNKNOWN`, the wrapper closes and no receiver append occurs.

See [WORK_ANCHOR.md](WORK_ANCHOR.md) for the ordering, trust assumptions, failure behavior and precise limits of these regressions.

## Reproduce on Windows x64

Run the following PowerShell commands from the experiment directory containing `requirements-win-py313.lock` and the test modules. Use a fresh virtual environment and check that each command succeeds before continuing. PowerShell activation is unnecessary.

### Create and check the environment

    py -3.13 -m venv .venv
    .\.venv\Scripts\python.exe -B -c "import sys,struct,platform; assert sys.version_info[:3]==(3,13,14) and sys.platform=='win32' and struct.calcsize('P')==8 and platform.machine().upper() in ('AMD64','X86_64'); print(sys.version)"

### Online installation

Use official PyPI as the package index. This installation requires network access to fetch the hash-pinned wheels.

    .\.venv\Scripts\python.exe -m pip install --require-hashes --only-binary=:all: -r requirements-win-py313.lock
    .\.venv\Scripts\python.exe -m pip check

### Independent offline installation

On a connected Windows x64 CPython 3.13.14 environment, download the exact official PyPI wheel set into an empty `wheelhouse` directory.

    .\.venv\Scripts\python.exe -m pip download --require-hashes --only-binary=:all: -r requirements-win-py313.lock -d wheelhouse

Transfer the wheelhouse alongside the repository and unchanged lock file. Create a fresh virtual environment on the offline host using the environment creation command above, then run the following commands.

    .\.venv\Scripts\python.exe -m pip install --no-index --find-links wheelhouse --require-hashes -r requirements-win-py313.lock
    .\.venv\Scripts\python.exe -m pip check

The offline installation uses only the local wheelhouse. The test suite and benchmark require no network access.

### Verified wheel identities

`requirements-win-py313.lock` pins the following five distributions.

| Exact filename | Bytes | SHA-256 |
|---|---:|---|
| `nemo_relay-1.0.1-cp311-abi3-win_amd64.whl` | 12768229 | `db83e4871c111db3b2715ee36398b42757e9460571cf1adb247180772021274f` |
| `cryptography-51.0.1-cp311-abi3-win_amd64.whl` | 3968981 | `4cff43c6fde29acf0466adca952a9be5832e08fc4486d2e2bc500578b15c4854` |
| `cffi-2.1.1-cp313-cp313-win_amd64.whl` | 185688 | `1aa5645c30469b09530c4ebca77ebf8f17618293c58f8549cb1a543a50236e7d` |
| `pycparser-3.12-py3-none-any.whl` | 62600 | `a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e` |
| `pynacl-1.6.2-cp38-abi3-win_amd64.whl` | 239754 | `62985f233210dee6548c223301b6c25440852e13d59a8b81490203c3227c5ba0` |

### Run the complete current suite

    .\.venv\Scripts\python.exe -B -m unittest -v test_relay_boundary test_durable_boundary test_sealed_boundary test_risk_boundary test_benchmark test_nonce_highwater test_work_anchor test_mandatory_anchor

The independently reproduced current result is **186 passing tests**.

Run the suite in isolation because Relay registrations are process-global. `-B` suppresses Python bytecode writes.

### Run the work-anchor tests separately

    .\.venv\Scripts\python.exe -B -m unittest -v test_work_anchor test_mandatory_anchor

The expected focused result is 33 passing tests (17 adapted and 16 new). The fixture uses actual child Python processes, temporary synthetic SQLite stores and the existing native SDK installation.

### Run the benchmark separately

    .\.venv\Scripts\python.exe -B benchmark.py

`benchmark-result.json` preserves the exact published v9 author benchmark JSON. Compare deterministic cases and counts with a fresh run. Timing values vary.

The standalone benchmark command is separate from the current suite verification. The historical five-episode findings below belong to the published v9 baseline.

## Native integration

The experiment uses the native `nemo_relay.guardrails.register_tool_conditional_execution` registration API, request and execution interceptors, and `nemo_relay.tools.execute`.

The initial conditional guard checks the proposed arguments before request rewriting. An interceptor can subsequently change those arguments, and execution middleware can invoke a continuation more than once.

The application therefore checks each actual invocation inside the fixed effect callback. Plain execution validates the final typed amount. Sealed and risk execution validate the final opaque reference against host-held authority and the authenticated envelope.

The mandatory anchored sealed mode additionally requires independently retained work admission after successful local admission and before the physical receiver insert.

The host supplies the approval, fixed tool identity, call ID and signed permit independently of the proposed arguments. Tool arguments and execution context cannot establish authority.

### Native boundary controls

The initial fixture approves exactly `{"amount": 7}`. The test-only baseline assigns a fresh operation ID to each invocation. The guarded receiver uses the signed token ID as its unique operation ID.

| Scenario | Baseline physical rows | Guarded physical rows |
|---|---:|---:|
| Approved 7 rewritten to 8 | 1 containing 8 | 0 |
| Exact approved execution | - | 1 containing 7 |
| Sequential repeated `next_call` | 2 | 1 |
| Concurrent `next_call` through `asyncio.gather` | 2 | 1 |
| Initial rejection | - | 0 |
| Revocation or epoch advancement before admission | - | 0 |
| Expired or unissued genuine permit | - | 0 |
| Invalid binding, signature, token or final arguments | - | 0 |
| Replay after consumption | - | 1 total |
| Two independently authorized call IDs | - | 2 total |
| Erased acknowledgement after commit | - | 1 total |

Tests independently reopen SQLite in read-only mode to inspect physical effects. The initial rejection control also checks that rewriting and execution never begin.

Concurrent native continuations exercise asyncio scheduling within one process. Separate durable tests exercise SQLite writer contention through threads.

## CFA integration

`relay_boundary.py` imports the unchanged published [CFA authority implementation](https://github.com/PetitLapinLabs/Cognitive-Firewall-Aperture/blob/f7ee30e4223761eed45f860d741236e6dc3cbc4a/authority.py).

| Property | Value |
|---|---|
| File | `authority.py` |
| Source commit | `f7ee30e4223761eed45f860d741236e6dc3cbc4a` |
| SHA-256 | `21d9f05437216cfcd04b066c19f8b4655a93e2824caeb92a750608896ce5e952` |
| License | MIT, see [LICENSE](LICENSE) |

The original adapter binds the subject, scope, tool, call ID, epoch, policy and exact approved integer amount into the signed authorization.

Under the owner lock, final authorization validates the actual arguments, verifies the signed token against host expectations, requires an existing `issued` lifecycle record and atomically consumes the grant before receiver insertion.

The explicit issuance check matters because CFA validation alone can accept a genuine token with an absent lifecycle record. The adapter reserves lifecycle writes for the trusted owner.

The original owner retains its signing secret, epoch and call ID reservations in memory. The durable extension adds persistent occurrence reservations and explicit recovery semantics. In every mode, authority consumption and receiver insertion remain separate transactions.

## Live-epoch nonce continuity

The sealed owner retains an in-memory high-water value for the original live key and epoch. Every nonce reservation compares the durable counter with that value under the existing owner writer.

A disagreement, failed reservation or ambiguous reservation outcome permanently closes the live cipher and clears retained grants before another cipher invocation. The owner does not automatically reopen or repair the counter.

Ordinary attempt-cap exhaustion preserves the current key and existing grants. Further nonce allocation requires successful manual rotation to a fresh key and a verified new epoch with a zero counter.

Final admission checks counter agreement when it reaches the counter guard. Earlier authority, risk or schema rejection can deny admission before that guard runs.

The invariant depends on continuity of the original trusted in-process state. Passive receipt reconciliation remains unchanged.

## Independently retained work admission

`Mode.ANCHORED_SEALED` is a separate durable identity, bound to the separately retained store and its immutable pin. Each claim launches the unchanged fixed local child process against the retained SQLite store. The trusted host must provision a fresh anchored identity; the previous opt-in `SEALED` store is not migrated.

The original final callback checks the exact reference, CFA authority, authenticated AES-GCM envelope and live nonce counter. Local authority consumption and the committed `UNKNOWN` marker precede the independent claim.

The child commits a permanent `(namespace, work_id)` tombstone before acknowledging the first admission. A correlated, authenticated `ALLOW` is required before receiver append.

Fresh child invocations retain the committed tombstones through the separate database. This does not provide owner restart recovery or sealed key recovery.

The protected mode rejects ordinary owner constructors and alternate ordinary dispatch paths. The shared owner dispatch rechecks the mandatory pin, current epoch and counter, exact receipt and local consumption before one correlated retained claim; only an exact `ALLOW` reaches the physical insertion helper. An authenticated duplicate denial remains consumed; ambiguity closes the live cipher. The fixture still trusts host code and independent retention, and private-method or direct-database abuse by a privileged host is outside scope. No `RiskOwner` integration is supplied.

See [MANDATORY_ANCHOR.md](MANDATORY_ANCHOR.md) for the current mode, tests, recovery and limitations. [WORK_ANCHOR.md](WORK_ANCHOR.md) preserves the earlier opt-in protocol history.

## Published v9 benchmark findings

Across five matched episodes per arm, both published baseline runs produced the same counts.

| Metric | Fixed | Adaptive |
|---|---:|---:|
| Synthetic stale-grant effects | 10/15 | 0/15 |
| Legitimate successes | 10/10 | 10/10 |
| Legitimate denials | 0 | 0 |
| Successful rotations | 5 | 5 |
| Durable nonce reservations | 25 | 25 |
| Inferred AES key generations | 10 | 10 |
| Scheduled exposure per episode | 50 logical s | 0 logical s |

Both arms preserved receipts committed before the high observation.

The fixed policy continued to accept eligible grants until its scripted rotation. The stale classification comes from synthetic scenario ground truth. The adaptive arm combines signed risk verification, fresh evidence, authenticated metadata and rotation. The comparison cannot isolate the effect of AES or establish actual attack prevention.

The timing direction differed between runs. See [BENCHMARK.md](BENCHMARK.md) for the historical measurements and interpretation.

These findings remain the published v9 baseline. Neither the historical 153- or 170-test suites nor the current 186-test suite provides a new five-episode timing comparison or an estimate of nonce high-water or work-anchor overhead.

## Maintainer discussion

The reproducible integration question is whether an application that requires exact final-effect authorization should repeat its checks inside the final callback after middleware transformation.

The native ordering and extension points are documented in the [pinned NVIDIA Relay implementation](https://github.com/NVIDIA/NeMo-Relay/blob/2e709eebed567dce512d61e4a0f1d4776bb7f48a/python/nemo_relay/tools.py#L159-L258) and [NVIDIA NeMo Relay 1.0.1 middleware documentation](https://docs.nvidia.com/nemo/relay/v1.0.1/instrument-applications/middleware).

Peers can independently reproduce the rewrite and continuation controls, inspect the receiver rows and compare the two application-defined policies using the commands above.

## Scope and limitations

The experiment assumes trusted host code, retained configuration, a trusted clock and local SQLite storage with the retention properties required by each fixture. Protected admission additionally requires the original live host.

The nonce high-water check detects counter disagreement while the original live owner retains uninterrupted in-memory state. It provides no general rollback protection for owner work records, CFA lifecycle or replay state, or receiver records.

The mandatory anchored fixture covers selected local database restorations while its separately retained anchor remains intact. Its synthetic shared-secret protocol assumes trusted host and child code, protected database access and pinned configuration. It establishes no independent administrative or physical trust separation.

There is no distributed commit, general exactly-once guarantee, joint rollback protection, remote trust protocol, encryption-key restart recovery or secure-erasure guarantee. Host compromise, rollback of process memory, anchor rollback and full-root restoration remain outside scope.

The signed monitor is deterministic and synthetic. It does not perform machine-learning attack detection.

The results establish bounded local behavior. They establish no NVIDIA vulnerability, new cipher, security certification, production readiness, cloud or remote security guarantee, economic advantage, payment capability, deployment or adoption.

