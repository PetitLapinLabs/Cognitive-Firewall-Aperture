# NeMo Relay 1.0.1 and CFA final-effect authorization

A reproducible local experiment integrating native NVIDIA NeMo Relay middleware with the published Cognitive Firewall Aperture (CFA) authority implementation.

The experiment checks whether authorization still holds when a tool reaches its final effect, including after argument rewriting, repeated execution, revocation, key rotation and signed risk observations.

The only effect is an SQLite `INSERT` into a temporary synthetic ledger. All amounts, notes, approvals and observations are synthetic. Execution requires no external service, model, provider, payment system or real funds.

## Documentation

| Document | Scope |
|---|---|
| [DURABLE.md](DURABLE.md) | Persistent work identity, admission, receiver receipts and passive recovery |
| [SEALED.md](SEALED.md) | AES-256-GCM envelopes, durable nonce allocation and manual rotation |
| [RISK.md](RISK.md) | Signed observations, freshness, bounded rotation and quarantine |
| [BENCHMARK.md](BENCHMARK.md) | Five matched episodes per arm, independent reproduction and measurement limits |

## Final verification

Both runs used Windows x64, CPython 3.13.14 and the five locked native and supporting distributions.

| Run | Unittest result | Suite duration | Benchmark |
|---|---:|---:|---|
| Author | 138/138 passed | 18.726 s | Five matched pairs |
| Independent reproduction | 138/138 passed | 45.037 s | Five matched pairs |

The independent reproduction was a separate run on the same Windows PC. All non-timing benchmark counts matched across runs. This establishes repeatability on that host, without establishing portability across machines or platforms.

## Reproduce on Windows x64

Run the following PowerShell commands from the repository root. Use a fresh virtual environment and check that each command succeeds before continuing. PowerShell activation is unnecessary.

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

### Run the complete suite and benchmark

    .\.venv\Scripts\python.exe -B -m unittest -v test_relay_boundary test_durable_boundary test_sealed_boundary test_risk_boundary test_benchmark
    .\.venv\Scripts\python.exe -B benchmark.py

Run the suite in isolation because Relay registrations are process-global. `-B` suppresses Python bytecode writes.

`benchmark-result.json` preserves the exact author benchmark JSON. Compare deterministic cases and counts with a fresh run. Timing values vary.

## Native integration

The experiment uses the native `nemo_relay.guardrails.register_tool_conditional_execution` registration API, request and execution interceptors, and `nemo_relay.tools.execute`.

The initial conditional guard checks the proposed arguments before request rewriting. An interceptor can subsequently change those arguments, and execution middleware can invoke a continuation more than once.

The application therefore checks each actual invocation inside the fixed effect callback. Plain execution validates the final typed amount. Sealed and risk execution validate the final opaque reference against host-held authority and the authenticated envelope.

The host supplies the approval, fixed tool identity, call ID and signed permit independently of the proposed arguments. Tool arguments and execution context cannot establish authority.

### Native boundary controls

The initial fixture approves exactly `{"amount": 7}`. The test-only baseline assigns a fresh operation ID to each invocation. The guarded receiver uses the signed token ID as its unique operation ID.

| Scenario | Baseline physical rows | Guarded physical rows |
|---|---:|---:|
| Approved 7 rewritten to 8 | 1 containing 8 | 0 |
| Exact approved execution | — | 1 containing 7 |
| Sequential repeated `next_call` | 2 | 1 |
| Concurrent `next_call` through `asyncio.gather` | 2 | 1 |
| Initial rejection | — | 0 |
| Revocation or epoch advancement before admission | — | 0 |
| Expired or unissued genuine permit | — | 0 |
| Invalid binding, signature, token or final arguments | — | 0 |
| Replay after consumption | — | 1 total |
| Two independently authorized call IDs | — | 2 total |
| Erased acknowledgement after commit | — | 1 total |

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

## Benchmark findings

Across five matched episodes per arm, both runs produced the same counts.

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

The timing direction differed between runs. See [BENCHMARK.md](BENCHMARK.md) for measurements and interpretation.

## Maintainer discussion

The reproducible integration question is whether an application that requires exact final-effect authorization should repeat its checks inside the final callback after middleware transformation.

The native ordering and extension points are documented in the [pinned NVIDIA Relay implementation](https://github.com/NVIDIA/NeMo-Relay/blob/2e709eebed567dce512d61e4a0f1d4776bb7f48a/python/nemo_relay/tools.py#L159-L258) and [NVIDIA NeMo Relay 1.0.1 middleware documentation](https://docs.nvidia.com/nemo/relay/v1.0.1/instrument-applications/middleware).

Peers can independently reproduce the rewrite and continuation controls, inspect the receiver rows and compare the two application-defined policies using the commands above.

## Scope and limitations

The experiment assumes trusted host code, retained configuration, current local SQLite files and a trusted clock. Protected admission additionally requires the original live host.

There is no distributed commit, joint rollback protection, remote trust protocol, encryption-key restart recovery or secure-erasure guarantee. The signed monitor is deterministic and synthetic. It does not perform machine-learning attack detection.

The results establish bounded local behavior. They establish no NVIDIA vulnerability, production readiness, economic advantage, payment capability, deployment or adoption.

