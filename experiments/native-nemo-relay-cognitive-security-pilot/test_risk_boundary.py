import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import nemo_relay

import durable_boundary as durable
from relay_boundary import Binding, TOOL
import risk_boundary as risk
import sealed_boundary as sealed
from test_sealed_boundary import event_snapshot


class Monitor:
    """Test-only signer. The runtime receives only its public key."""

    def __init__(self, config):
        self.config = config
        self.key = Ed25519PrivateKey.generate()

    @property
    def public_key(self):
        return self.key.public_key().public_bytes_raw()

    def sample(self, sequence, now, score=10):
        return risk.Observation(
            risk.DOMAIN, risk.VERSION,
            self.config.namespace, self.config.generation,
            risk.COMPONENT, sealed.RECIPIENT, TOOL,
            risk.POLICY_DIGEST, sequence, now,
            sha256(str(sequence).encode()).hexdigest(), score,
        )

    def sign(self, sample):
        # Independent encoding also signs deliberately malformed fixtures.
        body = json.dumps(
            asdict(sample), sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
        return self.key.sign(body)


class RiskTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.config = durable.Config(
            self.root, "risk-fixture", uuid.uuid4().hex, secrets.token_hex(32),
            mode=durable.Mode.RISK,
        )
        self.now = 1_800_000_000_000
        self.monitor = Monitor(self.config)
        self.owner = risk.RiskOwner.create(
            self.config, public_key=self.monitor.public_key,
            clock=lambda: self.now,
        )
        self.note = "PRIVATE_" + secrets.token_hex(24)

    def approval(self, name="first"):
        return durable.Approval(
            name, Binding("fixture", uuid.uuid4().hex, self.owner.epoch, 7)
        )

    def observe(self, sequence, score=10, advance=1):
        self.now += advance
        sample = self.monitor.sample(sequence, self.now, score)
        return self.owner.observe(sample, self.monitor.sign(sample))

    def issue(self, name="first"):
        host = self.approval(name)
        return host, self.owner.issue(host, self.note)

    def ready(self):
        self.assertEqual(self.observe(1), "LOW")
        return self.issue()

    def read(self, role, sql):
        path = self.root / ("durable-" + role + ".sqlite")
        with closing(sqlite3.connect(
            path.as_uri() + "?mode=ro", uri=True
        )) as db:
            return db.execute(sql).fetchall()

    def rows(self):
        return self.read(
            "receiver",
            "SELECT namespace,work_id,digest,token_id,call_id,amount "
            "FROM ledger ORDER BY rowid",
        )

    def tokens(self):
        return self.read(
            "authority", "SELECT token_id,status FROM token_status ORDER BY rowid"
        )

    def state(self):
        return self.read(
            "owner",
            "SELECT sequence,score,rotations,last_rotation_ms,mode FROM risk_state",
        )[0]

    def expected(self, host, grant):
        return (
            self.config.namespace, host.work_id,
            durable._digest(self.config, host, host.binding.amount),
            grant._permit.token_id, host.binding.call_id, host.binding.amount,
        )

    async def execute(self, host, grant, args=None):
        if args is None:
            args = {"ref": grant.ref}
        result = await self.owner.execute(grant, host, args)
        return dict(result.result)["committed"]

    def middleware(self, before=None, replacement=None, after=None):
        async def intercept(context, next_call):
            if before:
                before()
            args = context.args if replacement is None else replacement
            result = await next_call(dict(args))
            if after:
                after()
            return nemo_relay.ToolExecutionInterceptOutcome(
                result.result, annotation=result.annotation
            )

        name = "risk_" + uuid.uuid4().hex
        nemo_relay.intercepts.register_tool_execution(name, 10, intercept)
        self.addCleanup(nemo_relay.intercepts.deregister_tool_execution, name)

    async def test_low_is_not_an_approval(self):
        host = self.approval()
        with self.assertRaises(ValueError):
            self.owner.issue(host, self.note)
        self.observe(1)
        self.assertEqual(self.tokens(), [])
        self.assertEqual(self.read("owner", "SELECT * FROM work"), [])
        self.assertEqual(self.rows(), [])
        self.assertFalse(await self.execute(host, None, {"ref": "a" * 64}))
        grant = self.owner.issue(host, self.note)
        self.assertFalse(await self.execute(host, replace(grant)))
        self.assertTrue(await self.execute(host, grant))
        self.assertFalse(await self.execute(host, grant))
        self.assertEqual(self.rows(), [self.expected(host, grant)])

    async def test_public_key_validation_before_provisioning(self):
        for key in (
            None, True, "x" * 32, bytearray(32), b"", b"x" * 31,
            b"x" * 33, bytes(32), b"\x01" + bytes(31), b"\xff" * 32,
        ):
            with self.subTest(key=repr(key)):
                with self.assertRaises(ValueError):
                    risk.RiskOwner.create(self.config, public_key=key)

    async def test_native_point_validation_fails_closed(self):
        raw = self.monitor.public_key
        for outcome in (False, None, 1, RuntimeError("native failure")):
            with self.subTest(outcome=outcome):
                with patch.object(
                    risk.nacl.bindings, "crypto_core_ed25519_is_valid_point",
                    side_effect=[outcome],
                ) as validate, patch.object(risk, "Ed25519PublicKey") as backend:
                    with self.assertRaises(ValueError):
                        risk._public_key(raw)
                    validate.assert_called_once_with(raw)
                    backend.from_public_bytes.assert_not_called()

    async def test_risk_requires_exact_configuration_mode(self):
        for mode in (durable.Mode.PLAIN, durable.Mode.SEALED, "risk"):
            config = replace(self.config, mode=mode)
            with self.subTest(mode=mode):
                with self.assertRaises(ValueError):
                    durable.Owner.open(config)
                with self.assertRaises(ValueError):
                    risk.RiskOwner.create(config, public_key=self.monitor.public_key)
        with self.assertRaises(ValueError):
            sealed.SealedOwner.create(self.config)
        host, grant = self.ready()
        reopened = durable.Owner.open(self.config)
        self.assertEqual(reopened.recover(host, grant._permit).state, "UNKNOWN")
        self.assertIsNone(reopened._admit(
            grant._permit, host, {"amount": host.binding.amount},
            _check=(grant, grant.ref),
        ))
        self.assertEqual(self.rows(), [])
        self.assertTrue(await self.execute(host, grant))
        self.assertEqual(self.rows(), [self.expected(host, grant)])

    async def test_drop_only_risk_state_blocks_original_signed_grant(self):
        host, grant = self.ready()
        reopened = durable.Owner.open(self.config)
        with closing(sqlite3.connect(
            self.root / "durable-owner.sqlite"
        )) as db, db:
            db.execute("DROP TABLE risk_state")
        with self.assertRaises(durable.Conflict):
            durable.Owner.open(self.config)
        for mode in (durable.Mode.PLAIN, durable.Mode.SEALED):
            with self.assertRaises(ValueError):
                durable.Owner.open(replace(self.config, mode=mode))
        result = await reopened.execute(
            grant._permit, host, {"amount": host.binding.amount}
        )
        self.assertFalse(result.result["committed"])
        self.assertFalse(await self.execute(host, grant))
        self.assertEqual(self.tokens(), [(grant._permit.token_id, "issued")])
        self.assertEqual(self.rows(), [])

    async def test_signed_rejections_do_not_churn(self):
        host, grant = self.ready()
        cipher = self.owner._cipher
        original = self.state()
        self.now += 10
        valid = self.monitor.sample(2, self.now, 100)
        signature = self.monitor.sign(valid)
        other = Monitor(self.config)

        for bad_signature in (
            None, True, "x" * 64, bytearray(signature),
            signature[:-1], signature + b"x", bytes(64), other.sign(valid),
        ):
            with self.assertRaises(ValueError):
                self.owner.observe(valid, bad_signature)

        with self.assertRaises(ValueError):
            self.owner.observe(replace(valid, score=99), signature)
        with self.assertRaises(ValueError):
            self.owner.observe(asdict(valid), signature)

        for changes in (
            {"domain": "other"}, {"version": True}, {"version": 2},
            {"namespace": "other"}, {"generation": "other"},
            {"component": "other"}, {"recipient": "other"},
            {"resource": "other"}, {"config_digest": "f" * 64},
            {"sequence": True}, {"sequence": 0}, {"sequence": 1},
            {"sequence": 1.0}, {"sequence": 1 << 63},
            {"observed_ms": True}, {"observed_ms": self.now + 1},
            {"observed_ms": self.now - 10},
            {"observed_ms": self.now - 11},
            {"observed_ms": self.now - risk.FRESH_MS},
            {"evidence_digest": "A" * 64},
            {"evidence_digest": "a" * 63},
            {"evidence_digest": "a" * 64 + "\n"},
            {"evidence_digest": "g" * 64},
            {"score": True}, {"score": 1.0}, {"score": -1}, {"score": 101},
        ):
            sample = replace(valid, **changes)
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):
                    self.owner.observe(sample, self.monitor.sign(sample))

        self.assertIs(self.owner._cipher, cipher)
        self.assertEqual(self.owner.epoch, 0)
        self.assertEqual(self.state(), original)
        self.assertTrue(await self.execute(host, grant))

    async def test_replay_and_independent_sequence_and_time_order(self):
        sample = self.monitor.sample(5, self.now)
        signature = self.monitor.sign(sample)
        self.owner.observe(sample, signature)
        self.now += 10
        for candidate in (
            sample,
            replace(sample, sequence=4, observed_ms=self.now, score=90),
            replace(sample, sequence=6, score=90),
            replace(sample, sequence=7, observed_ms=self.now - 11, score=90),
        ):
            with self.assertRaises(ValueError):
                self.owner.observe(candidate, self.monitor.sign(candidate))
        self.assertEqual(self.state()[:3], (5, 10, 0))

    async def test_exact_persistence_and_risk_aad(self):
        host, grant = self.ready()
        sample = self.monitor.sample(1, self.now)
        body = risk.canonical_observation(sample)
        digest = sha256(body).hexdigest()
        self.assertEqual(
            self.read("owner", "SELECT body,signature,digest FROM risk_state"),
            [(body, self.monitor.sign(sample), digest)],
        )
        aad = self.read("owner", "SELECT aad FROM sealed_envelope")[0][0]
        self.assertEqual(json.loads(aad), {
            "domain": "cfa-risk-envelope-v1",
            "sealed_aad_digest": sha256(sealed._aad(
                self.config, grant._permit, grant.ref
            )).hexdigest(),
            "observation_digest": digest,
            "sequence": 1,
            "score": 10,
            "policy_digest": risk.POLICY_DIGEST,
            "fresh_until_ms": self.now + risk.FRESH_MS,
        })
        self.assertTrue(await self.execute(host, grant))

    async def test_new_low_invalidates_old_envelope_without_rotation(self):
        host, grant = self.ready()
        cipher = self.owner._cipher
        self.observe(2, 79)
        self.assertFalse(await self.execute(host, grant))
        self.assertIs(self.owner._cipher, cipher)
        self.assertEqual(self.tokens(), [(grant._permit.token_id, "issued")])
        new_host, new_grant = self.issue("second")
        self.assertTrue(await self.execute(new_host, new_grant))
        self.assertEqual(self.rows(), [self.expected(new_host, new_grant)])

    async def test_freshness_boundary_before_issue_and_final_admission(self):
        host, grant = self.ready()
        self.now += risk.FRESH_MS
        with self.assertRaises(ValueError):
            self.issue("late")
        self.assertFalse(await self.execute(host, grant))
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.tokens(), [(grant._permit.token_id, "issued")])
        self.observe(2)
        self.assertFalse(await self.execute(host, grant))

    async def test_clock_rollback_permanently_closes_host(self):
        host, grant = self.ready()
        self.now -= 1
        self.assertFalse(await self.execute(host, grant))
        self.assertIsNone(self.owner._cipher)
        self.now += 100
        with self.assertRaises(RuntimeError):
            self.observe(2)
        self.assertEqual(self.rows(), [])

    async def test_high_rotates_then_requires_new_low_and_new_grant(self):
        host, grant = self.ready()
        cipher = self.owner._cipher
        self.assertEqual(self.observe(2, 80), "HIGH")
        self.assertIsNot(self.owner._cipher, cipher)
        self.assertEqual(self.owner.epoch, 1)
        self.assertEqual(self.state(), (2, 80, 1, self.now, "HIGH"))
        self.assertFalse(await self.execute(host, grant))
        with self.assertRaises(ValueError):
            self.issue("blocked")
        self.assertEqual(self.observe(3, 0), "LOW")
        with self.assertRaises(ValueError):
            self.owner.issue(host, self.note)
        self.assertFalse(await self.execute(host, grant))
        new_host, new_grant = self.issue("new")
        self.assertEqual(new_host.binding.epoch, 1)
        self.assertTrue(await self.execute(new_host, new_grant))
        self.assertEqual(self.rows(), [self.expected(new_host, new_grant)])
        self.assertEqual(
            self.read("owner", "SELECT epoch,attempts FROM sealed_counter "
                      "ORDER BY epoch"),
            [(0, 1), (1, 1)],
        )
        self.assertEqual([s for _, s in self.tokens()], ["issued", "consumed"])

    async def test_high_between_relay_entry_and_final_callback(self):
        host, grant = self.ready()
        self.middleware(before=lambda: self.observe(2, 100))
        self.assertFalse(await self.execute(host, grant))
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.tokens(), [(grant._permit.token_id, "issued")])
        self.assertEqual(self.owner.epoch, 1)

    async def test_high_after_callback_preserves_committed_receipt(self):
        host, grant = self.ready()
        self.middleware(after=lambda: self.observe(2, 90))
        self.assertTrue(await self.execute(host, grant))
        self.assertEqual(self.rows(), [self.expected(host, grant)])
        self.assertEqual(self.owner.recover(host).state, "COMMITTED")
        self.assertEqual(self.owner.epoch, 1)

    async def test_final_native_ref_rewrite(self):
        host, grant = self.ready()
        _, other = self.issue("other")
        self.middleware(replacement={"ref": other.ref})
        self.assertFalse(await self.execute(host, grant))
        self.assertEqual(self.rows(), [])
        self.assertEqual([s for _, s in self.tokens()], ["issued", "issued"])

    async def test_reopened_durable_owner_cannot_bypass_sealing(self):
        host, grant = self.ready()
        reopened = durable.Owner.open(self.config)
        args = {"amount": host.binding.amount}
        for owner in (reopened, self.owner._owner):
            result = await owner.execute(grant._permit, host, args)
            self.assertFalse(result.result["committed"])
            self.assertIsNone(owner._admit(grant._permit, host, args))
            self.assertIsNone(owner._admit(
                grant._permit, host, args, _check=lambda db: True
            ))
        self.assertEqual(self.tokens(), [(grant._permit.token_id, "issued")])
        self.assertEqual(self.rows(), [])
        self.assertTrue(await self.execute(host, grant))

    async def test_missing_key_and_no_risk_reopen(self):
        host, grant = self.ready()
        self.owner._cipher = None
        self.assertFalse(await self.execute(host, grant))
        with self.assertRaises(RuntimeError):
            self.observe(2)
        with self.assertRaises(FileExistsError):
            risk.RiskOwner.create(self.config, public_key=self.monitor.public_key)
        self.assertFalse(hasattr(risk.RiskOwner, "open"))
        reopened = durable.Owner.open(self.config)
        self.assertEqual(reopened.recover(host).state, "UNKNOWN")
        self.assertEqual(self.rows(), [])

    async def test_writer_rechecks_persisted_risk_before_decryption(self):
        host, grant = self.ready()
        observations = []
        original = self.owner._verify

        def inspect(db, actual_grant, actual_host, ref):
            observations.append((
                db.in_transaction,
                db.execute("SELECT sequence,score FROM risk_state").fetchone(),
                self.tokens(),
            ))
            return original(db, actual_grant, actual_host, ref)

        with closing(sqlite3.connect(
            self.root / "durable-owner.sqlite"
        )) as db, db:
            db.execute("UPDATE risk_state SET score=99")

        with patch.object(self.owner, "_verify", side_effect=inspect):
            with patch.object(
                sealed.SealedOwner, "_verify",
                side_effect=AssertionError("decryption reached"),
            ):
                self.assertFalse(await self.execute(host, grant))
        self.assertEqual(observations, [
            (True, (1, 99), [(grant._permit.token_id, "issued")])
        ])
        self.assertEqual(self.rows(), [])

    async def test_cooldown_quarantine_survives_later_low(self):
        host, grant = self.ready()
        self.observe(2, 90)
        self.observe(3, 20)
        current_host, current = self.issue("current")
        self.assertEqual(self.observe(4, 90), "QUARANTINED")
        self.assertEqual(self.state()[2], 1)
        self.assertEqual(self.state()[4], "QUARANTINED")
        self.assertIsNone(self.owner._cipher)
        self.assertFalse(await self.execute(host, grant))
        self.assertFalse(await self.execute(current_host, current))
        with self.assertRaises(RuntimeError):
            self.observe(5, 0, risk.COOLDOWN_MS + 1)
        with self.assertRaises(RuntimeError):
            self.owner.rotate()
        self.assertEqual(self.rows(), [])

    async def test_lifetime_rotation_budget(self):
        for seq in range(1, risk.ROTATION_LIMIT + 1):
            self.assertEqual(
                self.observe(seq, 80, risk.COOLDOWN_MS), "HIGH"
            )
            self.assertEqual(self.owner.epoch, seq)
        self.assertEqual(
            self.observe(risk.ROTATION_LIMIT + 1, 100, risk.COOLDOWN_MS),
            "QUARANTINED",
        )
        self.assertEqual(self.state()[2], risk.ROTATION_LIMIT)
        self.assertIsNone(self.owner._cipher)
        with self.assertRaises(RuntimeError):
            self.observe(risk.ROTATION_LIMIT + 2, 0)
        self.assertEqual(self.rows(), [])

    async def test_high_durable_before_failed_native_rotation(self):
        host, grant = self.ready()
        seen = []

        def fail():
            seen.append(self.state())
            raise RuntimeError("epoch unavailable")

        with patch.object(self.owner._owner, "advance_epoch", side_effect=fail):
            with self.assertRaisesRegex(RuntimeError, "epoch unavailable"):
                self.observe(2, 100)

        self.assertEqual(seen, [(2, 100, 1, self.now, "PENDING")])
        self.assertEqual(self.state()[4], "QUARANTINED")
        self.assertIsNone(self.owner._cipher)
        self.assertFalse(await self.execute(host, grant))
        with self.assertRaises(RuntimeError):
            self.observe(3, 0)
        self.assertEqual(self.rows(), [])

    async def test_failed_fresh_key_generation_is_terminal(self):
        host, grant = self.ready()
        with patch.object(sealed, "AESGCM", autospec=True) as factory:
            factory.generate_key.side_effect = RuntimeError("key unavailable")
            with self.assertRaisesRegex(RuntimeError, "key unavailable"):
                self.observe(2, 95)
        self.assertEqual(self.state()[4], "QUARANTINED")
        self.assertIsNone(self.owner._cipher)
        self.assertEqual(
            self.read("owner", "SELECT epoch FROM owner_epoch"), [(1,)]
        )
        self.assertFalse(await self.execute(host, grant))
        with self.assertRaises(RuntimeError):
            self.observe(3)

    async def test_concurrent_effect_first_holds_lock_through_append(self):
        host, grant = self.ready()
        entered = threading.Event()
        attempted = threading.Event()
        release = threading.Event()
        original = self.owner._owner._append
        ordering = []

        def append(receipt):
            entered.set()
            if not release.wait(10):
                raise TimeoutError("append barrier")
            original(receipt)
            ordering.append("effect")

        def high():
            attempted.set()
            result = self.observe(2, 90)
            ordering.append("high")
            return result

        with patch.object(self.owner._owner, "_append", side_effect=append):
            with ThreadPoolExecutor(max_workers=2) as pool:
                effect = pool.submit(
                    self.owner._commit, grant, host, {"ref": grant.ref}
                )
                try:
                    self.assertTrue(entered.wait(10))
                    rotation = pool.submit(high)
                    self.assertTrue(attempted.wait(10))
                    self.assertFalse(rotation.done())
                    self.assertEqual(self.rows(), [])
                finally:
                    release.set()
                self.assertTrue(effect.result(timeout=20))
                self.assertEqual(rotation.result(timeout=20), "HIGH")
        self.assertEqual(ordering, ["effect", "high"])
        self.assertEqual(self.rows(), [self.expected(host, grant)])

    async def test_concurrent_high_first_blocks_waiting_effect(self):
        host, grant = self.ready()
        entered = threading.Event()
        attempted = threading.Event()
        release = threading.Event()
        original = self.owner._owner.advance_epoch

        def advance():
            entered.set()
            if not release.wait(10):
                raise TimeoutError("rotation barrier")
            return original()

        def effect():
            attempted.set()
            return self.owner._commit(grant, host, {"ref": grant.ref})

        with patch.object(self.owner._owner, "advance_epoch", side_effect=advance):
            with ThreadPoolExecutor(max_workers=2) as pool:
                rotation = pool.submit(self.observe, 2, 90)
                try:
                    self.assertTrue(entered.wait(10))
                    self.assertEqual(self.state()[4], "PENDING")
                    waiting = pool.submit(effect)
                    self.assertTrue(attempted.wait(10))
                    self.assertFalse(waiting.done())
                finally:
                    release.set()
                self.assertEqual(rotation.result(timeout=20), "HIGH")
                self.assertFalse(waiting.result(timeout=20))
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.tokens(), [(grant._permit.token_id, "issued")])

    async def test_native_events_contain_only_opaque_operation_input(self):
        host, grant = self.ready()
        events = []
        name = "risk_events_" + uuid.uuid4().hex

        def capture(event):
            events.append(event_snapshot(event))

        nemo_relay.subscribers.register(name, capture)
        try:
            self.assertTrue(await self.execute(host, grant))
            await nemo_relay.subscribers.flush_async()
        finally:
            nemo_relay.subscribers.deregister(name)

        rendered = "\n".join(events)
        self.assertTrue(events)
        self.assertIn(TOOL, rendered)
        self.assertIn(grant.ref, rendered)
        self.assertNotIn(self.note, rendered)
        self.assertNotIn(self.config.secret, rendered)
        self.assertNotIn(grant._permit.signed_token, rendered)
        self.assertNotIn(self.owner._state.signature.hex(), rendered)
        self.assertEqual(self.rows(), [self.expected(host, grant)])


if __name__ == "__main__":
    unittest.main()
