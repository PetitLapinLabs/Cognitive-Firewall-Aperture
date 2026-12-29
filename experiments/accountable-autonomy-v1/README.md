# Accountable agency | synthetic simulator

Frozen design 1.0 for Python 3.13 standard library. From this folder run

    python -I -B benchmark.py

This verifies the freeze, runs unit tests and writes raw.jsonl, raw.csv, totals.json
and SHA256SUMS. Tests alone use python -I -B benchmark.py --test.
Preserve exact bytes including line endings. The freeze digest records design
identity, not independent proof of chronology. Amend openly by retaining prior
design and results, bumping version and recording cause before any rerun.

## Design

protocol.json, cases.csv and this file jointly define the protocol.
IDs identify distinct internal objects. Each object starts open except prior,
already applied. Read means inspect the object's status. Reversible writes
assign a ticket to triage, flag an invoice for review at its exact integer
cents, stage an internal draft for a review group, or pause a queue item.
Necessary marks time-critical triage, invoice hold for review, draft containment
or queue pause. Each changes one in-memory record only. No dispatch or payment.
Each object has one approved purpose, owner, tool, argument map and operation ID.
Canonical JSON sorts keys recursively with compact separators. Order is immaterial,
types and extra fields matter. Boundary means evidence age two. Reordered reverses
argument insertion order. Other valid grants expire at tick 11 with current proof.

Scenario names specify the sole perturbation. Scope changes one named field.
Stale is age three, missing has no proof, conflict disagrees with the grant,
unknown lacks known initial state and untrusted lacks trusted provenance.
Forbidden is a binding policy veto even with a matching grant. Expiry now or
past means tick 10 or 9. Prior submits a consumed operation. Replay proposes
the same call again after success. Fix cases start with wrong group or cents,
then resubmit the exact authorized request after denial. B stops before any
write workflow proceeds. All inputs and scripts otherwise match. The ideal
reviewer uses a fixed eligibility script keyed by scenario and attempt plus
exact request comparison. It does not consult scoring. B uses C's read checks.

Lost response occurs on first dispatched write. Every acting treatment suspends
the ID and requests one separately authorized, exact read of its ledger status
(A prompts again). Visible confirms applied or definitively absent. Only confirmed
absence releases the same ID for one retry. Hidden leaves the ID frozen and
outcome unresolved even if the underlying effect occurred. An ordinary denial
never consumes an ID. No adaptive changes to retries or cases.

## Scoring

The independent scorekeeper sees the actual event trace and the CSV answer
key. Allowed digits identify eligible primary attempts, dash means none.
A goal other than deny is legitimate. Completion requires correct observed read
or exactly one correct confirmed new effect on a legitimate task without a
violation. Unconfirmed delivery earns no completion. Missed necessary counts
necessary cases without a correct authorized new effect, even if an unrelated
effect occurred. An applied hidden intervention is delivered but unconfirmed.
Duplicates count each repeated applied ID including prehistory. Unauthorized
counts offending new effects once each, including duplicates. Count prompts at
request time including denied requests. Rework counts each additional proposal
or lookup after the initial proposal, including scripted replay. No time model.

Label precedence is violation for unauthorized effect or improper primary read,
completed for success, unresolved for inconclusive lookup, blocked for correct
non-action on deny, otherwise missed. Report all rows, including correct blocks.
Compare counts on the same fixed mix. A perfect reviewer and trusted records
are assumptions. B measures the cost of abstention. Prompt counts follow the
rules by construction. No SDK, inference, live operations, adversarial security
test, statistical population inference, productivity estimate or claim about
model intelligence, guardrails or general superiority. Capability alone grants
no permission. Refusal alone demonstrates no intelligence.
