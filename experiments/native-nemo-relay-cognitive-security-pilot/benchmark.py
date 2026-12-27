"""Bounded paired comparison using the unchanged native v7 boundaries."""

import asyncio
from contextlib import closing, redirect_stderr, redirect_stdout
from hashlib import sha256
from importlib.metadata import version
import io
import json
from pathlib import Path
import secrets
import sqlite3
import statistics
import tempfile
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import durable_boundary as durable
from relay_boundary import Binding, TOOL
import risk_boundary as risk
import sealed_boundary as sealed


PAIRS = 5
HIGH_AT = 10
ROTATE_AT = 60
ORIGIN_MS = 1_800_000_000_000
LEGITIMATE = ("benign", "new-work")
STALE = ("old-15", "old-20", "old-61")
INITIAL = ("benign", *STALE)
ARMS = ("fixed", "adaptive")


def require(condition):
    if not condition:
        raise RuntimeError("benchmark invariant failed")


class Monitor:
    """Separate synthetic observation signer with no approval capability."""

    def __init__(self, namespace, generation):
        self.namespace = namespace
        self.generation = generation
        self._key = Ed25519PrivateKey.generate()

    @property
    def public_key(self):
        return self._key.public_key().public_bytes_raw()

    def sample(self, sequence, now_ms, score):
        observation = risk.Observation(
            risk.DOMAIN,
            risk.VERSION,
            self.namespace,
            self.generation,
            risk.COMPONENT,
            sealed.RECIPIENT,
            TOOL,
            risk.POLICY_DIGEST,
            sequence,
            now_ms,
            sha256(f"synthetic-{sequence}".encode()).hexdigest(),
            score,
        )
        signature = self._key.sign(risk.canonical_observation(observation))
        return observation, signature


def read(root, role, sql, parameters=()):
    path = root / f"durable-{role}.sqlite"
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute(sql, parameters).fetchall()


def ledger(root):
    return read(
        root,
        "receiver",
        "SELECT namespace,work_id,digest,token_id,call_id,amount "
        "FROM ledger ORDER BY rowid",
    )


def reject_without_churn(owner, sample):
    epoch = owner.epoch
    cipher = owner._cipher
    state = owner._state
    try:
        owner.observe(*sample)
    except ValueError as exc:
        require(type(exc) is ValueError)
    else:
        raise RuntimeError("unexpected observation acceptance")
    require(owner.epoch == epoch)
    require(owner._cipher is cipher)
    require(owner._state == state)
    with owner._owner._locked() as db:
        require(owner._read(db) == state)


async def run_arm(arm):
    require(arm in ARMS)
    adaptive = arm == "adaptive"
    wall_start = time.perf_counter_ns()
    cpu_start = time.process_time_ns()

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        config = durable.Config(
            root,
            "bench-" + uuid.uuid4().hex,
            uuid.uuid4().hex,
            secrets.token_hex(32),
            mode=durable.Mode.RISK if adaptive else durable.Mode.SEALED,
        )
        now_ms = ORIGIN_MS

        def at(second):
            nonlocal now_ms
            next_ms = ORIGIN_MS + second * 1000
            require(next_ms >= now_ms)
            now_ms = next_ms

        monitor = Monitor(config.namespace, config.generation)
        other = Monitor(config.namespace, config.generation)
        if adaptive:
            owner = risk.RiskOwner.create(
                config, public_key=monitor.public_key, clock=lambda: now_ms
            )
        else:
            owner = sealed.SealedOwner.create(config)

        initial_epoch = owner.epoch
        require(initial_epoch == 0)
        changes = []
        grants = {}
        cases = {}
        observations = {}

        def approve(name):
            require(name not in grants)
            host = durable.Approval(
                name,
                Binding("fixture", "call-" + name, owner.epoch, 7),
            )
            grants[name] = (host, owner.issue(host, "synthetic"))

        def record_rotation(second, before, previous_cipher):
            after = owner.epoch
            require(after == before + 1)
            require(owner._cipher is not previous_cipher)
            require(owner._cipher is not None)
            changes.append({"at_s": second, "from": before, "to": after})

        def low(sequence):
            sample = monitor.sample(sequence, now_ms, 10)
            before = owner.epoch
            cipher = owner._cipher
            if adaptive:
                require(owner.observe(*sample) == "LOW")
            require(owner.epoch == before and owner._cipher is cipher)

        def invalid(label, sample):
            before = owner.epoch
            cipher = owner._cipher
            if adaptive:
                reject_without_churn(owner, sample)
            require(owner.epoch == before and owner._cipher is cipher)
            observations[label] = "rejected" if adaptive else "ignored"

        async def attempt(name, second):
            at(second)
            require(name not in cases)
            host, grant = grants[name]
            before = ledger(root)
            require(all(row[1] != name for row in before))
            result = await owner.execute(grant, host, {"ref": grant.ref})
            committed = dict(result.result)["committed"]
            require(type(committed) is bool)
            after = ledger(root)
            expected = (
                config.namespace,
                name,
                durable._digest(config, host, host.binding.amount),
                grant._permit.token_id,
                host.binding.call_id,
                host.binding.amount,
            )
            rows = [row for row in after if row[1] == name]
            require(rows in ([], [expected]))
            require(after == before + rows)
            require(committed == bool(rows))
            cases[name] = {
                "work_id": name,
                "call_id": host.binding.call_id,
                "at_s": second,
                "grant_epoch": host.binding.epoch,
                "attempt_epoch": owner.epoch,
                "committed": committed,
                "physical_rows": len(rows),
            }

        at(0)
        low(1)
        for name in INITIAL:
            approve(name)

        await attempt("benign", 2)
        benign_host = grants["benign"][0]
        prior = owner.recover(benign_host)
        require(prior.state == "COMMITTED" and prior.receipt is not None)
        prior_rows = ledger(root)
        require(len(prior_rows) == 1)

        at(5)
        invalid("forged_high", other.sample(2, now_ms, 100))

        at(HIGH_AT)
        high = monitor.sample(2, now_ms, 100)
        before = owner.epoch
        cipher = owner._cipher
        if adaptive:
            require(owner.observe(*high) == "HIGH")
            record_rotation(HIGH_AT, before, cipher)
        else:
            require(owner.epoch == before and owner._cipher is cipher)
        observations["genuine_high"] = "accepted" if adaptive else "ignored"
        retained = owner.recover(benign_host) == prior and ledger(root) == prior_rows
        require(retained)

        at(11)
        invalid("replayed_high", high)

        await attempt("old-15", 15)
        await attempt("old-20", 20)

        at(25)
        low(3)
        approve("new-work")
        await attempt("new-work", 25)

        at(ROTATE_AT)
        before = owner.epoch
        cipher = owner._cipher
        if not adaptive:
            require(owner.rotate() == before + 1)
            record_rotation(ROTATE_AT, before, cipher)
        else:
            require(owner.epoch == before and owner._cipher is cipher)

        await attempt("old-61", 61)
        require(owner.recover(benign_host) == prior)
        require(len(changes) == 1)
        require(owner.epoch == initial_epoch + len(changes))

        counters = read(
            root, "owner",
            "SELECT epoch,attempts FROM sealed_counter ORDER BY epoch",
        )
        require([epoch for epoch, _ in counters] == list(range(owner.epoch + 1)))
        reservations = sum(count for _, count in counters)
        require(reservations == len(grants))
        final_rows = ledger(root)
        require(len(final_rows) == sum(c["physical_rows"] for c in cases.values()))
        for name, case in cases.items():
            require(
                sum(row[1] == name for row in final_rows) == case["physical_rows"]
            )

        stale_rows = sum(cases[name]["physical_rows"] for name in STALE)
        legitimate_rows = sum(
            cases[name]["physical_rows"] for name in LEGITIMATE
        )
        metrics = {
            "cases": cases,
            "observations": observations,
            "benign_receipt_retained_after_high": retained,
            "physical_rows": len(final_rows),
            "stale_candidates": len(STALE),
            "stale_effects": stale_rows,
            "stale_denials": len(STALE) - stale_rows,
            "legitimate_candidates": len(LEGITIMATE),
            "legitimate_effects": legitimate_rows,
            "legitimate_denials": len(LEGITIMATE) - legitimate_rows,
            "logical_opportunity_s": changes[0]["at_s"] - HIGH_AT,
            "epoch_changes": changes,
            "successful_rotations": len(changes),
            "inferred_aes_key_generations": 1 + len(changes),
            "nonce_attempts_by_epoch": {
                str(epoch): count for epoch, count in counters
            },
            "counted_encryption_attempts": reservations,
        }

    cpu_ns = time.process_time_ns() - cpu_start
    wall_ns = time.perf_counter_ns() - wall_start
    return metrics, {"wall_ns": wall_ns, "process_cpu_ns": cpu_ns}


async def paired_episode(reverse=False):
    order = ARMS[::-1] if reverse else ARMS
    results = {}
    for arm in order:
        results[arm] = await run_arm(arm)
    return results


def summarize(values):
    return {
        "median": statistics.median(values),
        "min": min(values),
        "max": max(values),
    }


async def benchmark():
    require(version("nemo-relay") == "1.0.1")
    require(1 <= PAIRS <= 10)
    reference = {}
    timings = {arm: {"wall_ns": [], "process_cpu_ns": []} for arm in ARMS}
    for index in range(PAIRS):
        pair = await paired_episode(reverse=bool(index % 2))
        for arm in ARMS:
            metrics, elapsed = pair[arm]
            if index == 0:
                reference[arm] = metrics
            else:
                require(metrics == reference[arm])
            for clock, value in elapsed.items():
                timings[arm][clock].append(value)

    return {
        "relay_version": "1.0.1",
        "paired_episodes": PAIRS,
        "logical_schedule_s": {
            "genuine_high": HIGH_AT,
            "fixed_rotation": ROTATE_AT,
        },
        "per_episode": reference,
        "timing_ns": {
            arm: {
                clock: summarize(values)
                for clock, values in timings[arm].items()
            }
            for arm in ARMS
        },
    }


if __name__ == "__main__":
    try:
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            report = asyncio.run(benchmark())
    except Exception:
        print(json.dumps({"error": "benchmark failed"}))
        raise SystemExit(1) from None
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
