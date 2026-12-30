# CCS v1.4.0 offline receipt replay

CFA base 6c750c574d9d11337b0534b314d04aaecde6f3bd on research/ccs-v14-vector-evidence-pilot.
Standalone evidence only. No runtime adapter, package change, network, accounts or real effects.

## Prepare once outside the CFA checkout

Use Windows x64, CPython 3.13.14 with pip, recent Git and PowerShell.
Run the blocks from the CFA checkout root in one session. Replace the example
base with a fresh trusted local directory. Only the optional preparation
steps contact GitHub and PyPI. Skip them for already prepared trees and
set the two root variables to their absolute local paths.

~~~powershell
$base = 'C:\CCS-prep'
$source = "$base\source"
$sdk = "$base\installed"
$wheels = "$base\wheels"
$pins = "$base\requirements.txt"
$rev = 'dd5be5a49ad79860cae049b96a924e0bf3c3c3f4'
New-Item -ItemType Directory -Path $base -ErrorAction Stop
git init "$source"
if ($LASTEXITCODE) { throw 'init failed' }
git -C "$source" config core.autocrlf false
if ($LASTEXITCODE) { throw 'config failed' }
git -C "$source" remote add origin https://github.com/DSHCorrectover/ccs-conformance-vectors.git
git -C "$source" fetch --no-tags --depth=1 --filter=blob:none origin $rev
if ($LASTEXITCODE -or (git -C "$source" rev-parse FETCH_HEAD) -ne $rev) { throw 'wrong revision' }
git -C "$source" restore --source=$rev --worktree -- LICENSE checkers/LICENSE checkers/independent_checker.py vectors/v1.4.0-conformance
if ($LASTEXITCODE) { throw 'restore failed' }
~~~

This requests a partial fetch and restores only the listed paths. Do not
execute repository scripts during setup. Download official PyPI wheels
only, with every dependency pinned. Stop on any mismatch.

~~~powershell
@'
jcs==0.3.0 --hash=sha256:c8e0113e717873f22ea7090cf877eed45a8715997eedc60c18ff789a3e89106d
cryptography==51.0.1 --hash=sha256:4cff43c6fde29acf0466adca952a9be5832e08fc4486d2e2bc500578b15c4854
cffi==2.1.1 --hash=sha256:1aa5645c30469b09530c4ebca77ebf8f17618293c58f8549cb1a543a50236e7d
pycparser==3.12 --hash=sha256:a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e
'@ | Set-Content -LiteralPath $pins -Encoding ascii
python -I -B -m pip --isolated --disable-pip-version-check download --index-url https://pypi.org/simple --only-binary=:all: --no-deps --require-hashes -r "$pins" --dest "$wheels"
if ($LASTEXITCODE) { throw 'wheel download failed' }
~~~

Disconnect before installing into the fresh target. Keep both trees
read-only and stable during replay and tests.

~~~powershell
python -I -B -m pip --isolated --disable-pip-version-check install --no-index --find-links "$wheels" --only-binary=:all: --no-deps --require-hashes --no-compile -r "$pins" --target "$sdk"
if ($LASTEXITCODE) { throw 'offline install failed' }
~~~

## Run offline from the CFA checkout root

Both launchers require at least 1536 MiB of available physical memory.
Run serially with the same interpreter.

~~~powershell
$d = 'experiments/ccs-v14-vector-evidence-pilot'
python -I -S -B -X utf8 "$d/replay.py" --source-root "$source" --sdk-root "$sdk"
if ($LASTEXITCODE) { throw 'replay failed' }
python -I -S -B -X utf8 "$d/test_replay.py" --source-root "$source" --sdk-root "$sdk"
if ($LASTEXITCODE) { throw 'tests failed' }
Get-FileHash "$d/*.py" -Algorithm SHA256 | Format-List Hash,Path
~~~

Local run with previously prepared inputs measured 1847 MiB before replay
and 1832 MiB before tests. All six pilot tests passed with zero skips.
No other suite ran. Local SHA256 including tested line endings

~~~text
fc837a98f65471f83632b2c9a1953d8974a6fbd0ca1621a0aa598ccdf2a88716  replay.py
f9cddd5f2d6ee686c5454472521a0bf1f4a12259d651ad8c91f2a6cb5a9695a3  test_replay.py
~~~

## Evidence and limits

[Public vector repository](https://github.com/DSHCorrectover/ccs-conformance-vectors/tree/dd5be5a49ad79860cae049b96a924e0bf3c3c3f4)
at dd5be5a49ad79860cae049b96a924e0bf3c3c3f4. Root and data CC0, independent
checker separately MIT under checkers/LICENSE. Neither is vendored.

| Input | Git blob | SHA256 |
|---|---|---|
| checkers/independent_checker.py | ded174fedffccb3cd365ad8f459946601237910a | a96b1cb9ab46d164013bd88aeb868789cf1e109c4850c9ce26cbb5a17ddb96de |
| vectors/v1.4.0-conformance/manifest.json | f8788ca276b4b37115f91a093df62f79cc69e96c | ad54da9ce62cb147adfc555f828ba36347aa1147318f816063455dadffc94d08 |

Prepared wheel SHA256 from setup evidence. Replay checks installed distribution
versions, relies on the trusted installation and does not fetch or rebuild wheels.
Trusted provenance was recorded for jcs and cryptography (pyca revision
7004813b5d1f573103c5357128c6443fbf49e861).

The runner locks manifest bytes before parsing, walks local entries without
following reparse points, checks exact membership and hashes all 513 members
(514 files including manifest). It compiles only the digest-checked checker
buffer and invokes its unchanged main with the corpus directory. Vector strings
stay inert. Raw checker output stays in memory. Python audit hooks reject common
process and socket events. This is no OS sandbox. Both trees and their ancestors
must be trusted and stable throughout because the checker reopens files.

The runner counts expected.json parents and receipt*.json siblings independently
of discovery, excluding auxiliary originals. A profile callback observes verify_case
returns during one run. Both real runs agreed with the predeclared baseline.

| Measure | Expected | Observed |
|---|---:|---:|
| Cases | 66 | 66 discovered, 66 matched |
| Admitted receipts | 73 | 73 processed |
| Individual receipt checks passing | 1515/1587 | 1515/1587 |
| Checker exit | 0 | 0 |

The 72 failed checks are compatible with expected negatives. Processing 73
receipts says nothing about how many signatures succeeded. This reproduces
the authored checker's own structure, signature, temporal, linkage and other
case checks. It gives no certification, performance or security conclusion.
Setup evidence records a 404 for the Correctover/ccs-verifier repository API
and no PyPI provenance for 1.8.2. No production ccs-verifier was installed or run.

[Draft 12](https://datatracker.ietf.org/doc/html/draft-correctover-ccs-12)
is an individual Internet-Draft without IETF endorsement. Its normative
receipt signatures use Ed25519 over RFC 8785 canonical bytes. Public v1.4.0
vectors do not establish draft-12 compliance. Section 14.2 describes informative
PQ methodology, not PQ receipts. The 3,570-vector DOI 10.5281/zenodo.24777674
was inaccessible in setup and absent from this public repo. No PQ testing or claims.

CFA alpha2 / CF-KYA checks authority for the exact operation separately from
local receiver reconciliation. A signature authenticates a statement under a
key. It cannot independently establish a physical effect. Embedded self-key
VERIFIED does not imply trusted ACCEPTED. The deterministic corpus key carries
no real trust. Never grant authority or derive ACK from CCS ALLOW. Without
sufficient receiver evidence the result remains unknown.

## Proposed separate work only

For a future [intake](https://github.com/DSHCorrectover/ccs-conformance-vectors/blob/dd5be5a49ad79860cae049b96a924e0bf3c3c3f4/VECTOR-INTAKE.md)
hold a valid signed success event and exact operation binding fixed across
two observations. After response loss, the independent receiver lookup is
still pending. Record unknown and do not retry. Once recovered receiver
evidence is visible and matches the operation digest, receiver ID and
idempotency key, record ACK. Independently confirm one simulated ledger
effect throughout. Predeclare these expectations and check authority
separately. The question is when independent evidence supports reconciliation.
Exclude the x402 scenario already covered by issue #4.

For any separate proposal, use one record per file with expected outcome
and count, a manifest with source, author, pinned revision, replay credit,
per-file SHA256 and expectations, README replay commands and a separate
digest lock covering manifest, README and records. No fixture pack in this branch.
