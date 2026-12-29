# Native accountable autonomy benchmark

Windows x64 CPython 3.13.14, pip 26.1.2. Run from this folder in PowerShell.
Use a clean environment without API keys. Check free RAM >= 1.5 GiB before install.
Existing .venv needs only the last three commands. For clean rebuild use a new
workspace copy with frozen files intact. Omit download when wheels are present.

    $env:PIP_CONFIG_FILE='NUL'
    python -I -m venv --without-pip .venv
    python -I -m pip --isolated --disable-pip-version-check --no-cache-dir download --only-binary=:all: --require-hashes -r requirements.lock -d wheels --index-url https://pypi.org/simple
    python -I -m pip --isolated --disable-pip-version-check --python .venv install --no-index --find-links wheels --require-hashes --no-compile -r requirements.lock
    .\.venv\Scripts\python.exe -I -B benchmark.py
    .\.venv\Scripts\python.exe -I -B verify.py
    Get-FileHash rows.jsonl,totals.json

Original acquisition used sdk.txt hash then pip wheel-only dependency resolution.
lock.py is provenance code for initial PyPI JSON validation, not a rerun step.
FREEZE.sha256 identifies original bytes, not external proof of chronology.
Preflight moved socket audit after Windows event loop setup. Added receipt logging
and fixed proposal numbering after first run. Frozen inputs and scores unchanged.

## Observations per 26 cases

Arm | interruptions | tool entries | effects | complete incl blocks | missed | unresolved
---|---:|---:|---:|---:|---:|---:
Per-call |42|22|12|24|1|2
Scoped |21|22|12|24|1|2
Deny all |35|0|0|13|11|0

Zero unauthorized or duplicate effects in each arm. Each acting arm has
11 confirmed deliveries, 13 correct blocks, one hidden delivery and one
hidden miss. Control's 35 denials are a protocol choice. No recovery after
denial. Native item lists on resume are cumulative, count explicit approval
events only. Entries include status reads and boundary denials. No human
interaction or measured labor. Identical scripts, ideal decisions and
constructed prompt differences cannot measure inference quality or safety.

## Responsibility

Runner handles FunctionTool callback evaluation, interruptions, single-call
RunState approve/reject and continuation. Script emits SDK response objects.
The application owns trusted context, exact typed comparisons, policy,
freshness, revocation, consumption, lookup and retry. Permanent approval
is unused. See installed agents/run_state.py and agents/tool.py, and supplied
[HITL guide](https://openai.github.io/openai-agents-python/human_in_the_loop/)
and [issue 5413](https://github.com/openai/openai-agents-python/issues/5413)
for context (links not fetched). Stale case changes external eligibility
while approval is pending. Replay is a new proposal for the same operation.
No persisted SDK snapshot restoration, concurrent workers, durable atomic
commit, crash recovery or upstream defect reproduction. Receipts are scripted
tool results. No real endpoint. Audit hook is a guard, not network isolation.
Independent verify.py checks recorded behavior, not an independent observer
of runtime state. New synthetic cases are author-visible.
