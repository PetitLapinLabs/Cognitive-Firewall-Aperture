import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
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

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import nemo_relay

from authority import deserialize_token
import durable_boundary as durable
from durable_boundary import Approval, Config, Conflict, Recovery
from relay_boundary import Binding, POLICY, TOOL
import sealed_boundary as sealed
from sealed_boundary import SealedOwner
from test_relay_boundary import advanced_authority_clock


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def digest(value):
    return sha256(value).hexdigest()


def event_snapshot(event):
    """Inspect native event data without relying solely on object identity."""
    parts = [repr(event)]
    for name in ("to_dict", "model_dump", "model_dump_json", "dict", "json"):
        method = getattr(event, name, None)
        if callable(method):
            try:
                parts.append(repr(method()))
            except (TypeError, ValueError, AttributeError):
                pass
    if hasattr(event, "__dict__"):
        parts.append(repr(vars(event)))
    for name in (
        "args", "arguments", "tool_args", "tool_name", "tool_call_id",
        "result", "payload", "data", "request", "response", "context",
        "event", "metadata", "name", "input", "output",
    ):
        value = getattr(event, name, None)
        if value is not None and not callable(value):
            parts.append(repr(value))
    return "\n".join(parts)


class SealedBoundaryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.config = Config(
            self.root, "sealed-fixture", uuid.uuid4().hex,
            secrets.token_hex(32),
            mode=durable.Mode.SEALED,
        )
        self.owner = SealedOwner.create(self.config, attempt_limit=12)
        self.host = self.approval("work-001")
        self.note = "PRIVATE_NOTE_" + secrets.token_hex(24)
        self.grant = self.owner.issue(self.host, self.note)
        self.seen = []
        self.rewrites = []
        self.results = []

    def approval(self, work_id, amount=7):
        return Approval(
            work_id,
            Binding(
                subject="fixture-subject",
                call_id=uuid.uuid4().hex,
                epoch=self.owner.epoch,
                amount=amount,
            ),
        )

    def read(self, role, sql, parameters=()):
        path = self.root / ("durable-" + role + ".sqlite")
        with closing(sqlite3.connect(
            path.as_uri() + "?mode=ro", uri=True
        )) as db:
            return db.execute(sql, parameters).fetchall()

    def write(self, role, sql, parameters=()):
        path = self.root / ("durable-" + role + ".sqlite")
        with closing(sqlite3.connect(path)) as db, db:
            return db.execute(sql, parameters).rowcount

    def rows(self):
        return self.read(
            "receiver",
            "SELECT namespace, work_id, digest, token_id, call_id, amount "
            "FROM ledger ORDER BY rowid",
        )

    def tokens(self):
        return self.read(
            "authority",
            "SELECT token_id, status FROM token_status ORDER BY rowid",
        )

    def counters(self):
        return self.read(
            "owner", "SELECT epoch, attempts FROM sealed_counter ORDER BY epoch"
        )

    def envelope(self, grant=None):
        grant = self.grant if grant is None else grant
        rows = self.read(
            "owner",
            "SELECT ref, work_id, epoch, nonce, aad, ciphertext, digest "
            "FROM sealed_envelope WHERE ref = ?",
            (grant.ref,),
        )
        self.assertEqual(len(rows), 1)
        return rows[0]

    def expected(self, host=None, grant=None):
        host = self.host if host is None else host
        grant = self.grant if grant is None else grant
        token = deserialize_token(grant._permit.signed_token)
        return (
            self.config.namespace, host.work_id, token.payload_hash,
            token.token_id, host.binding.call_id, host.binding.amount,
        )

    async def execute(self, grant=None, host=None, args=None):
        grant = self.grant if grant is None else grant
        host = self.host if host is None else host
        args = {"ref": grant.ref} if args is None else args
        result = await self.owner.execute(grant, host, args)
        return dict(result.result)

    def assert_unspent(self):
        self.assertEqual(self.rows(), [])
        self.assertEqual(
            self.tokens(), [(self.grant._permit.token_id, "issued")]
        )
        self.assertEqual(
            self.read("owner", "SELECT state FROM work"), [("ISSUED",)]
        )

    def guard(self):
        def inspect(tool_name, args):
            if tool_name == TOOL:
                self.seen.append(dict(args))
            return None

        name = "sealed_guard_" + uuid.uuid4().hex
        nemo_relay.guardrails.register_tool_conditional_execution(
            name, 10, inspect
        )
        self.addCleanup(
            nemo_relay.guardrails.deregister_tool_conditional_execution, name
        )

    def rewrite(self, replacement):
        def change(tool_name, args):
            if tool_name != TOOL:
                return args
            self.rewrites.append(dict(args))
            return dict(replacement)

        name = "sealed_request_" + uuid.uuid4().hex
        nemo_relay.intercepts.register_tool_request(name, 10, False, change)
        self.addCleanup(nemo_relay.intercepts.deregister_tool_request, name)

    def middleware(self, *, concurrent=False, replacement=None, before=None):
        async def intercept(context, next_call):
            if before is not None:
                before()

            async def invoke(args):
                result = await next_call(args)
                self.results.append(dict(result.result))
                return result

            if concurrent:
                _, result = await asyncio.gather(
                    invoke(dict(context.args)),
                    invoke(dict(context.args)),
                )
            else:
                args = context.args if replacement is None else replacement
                result = await invoke(dict(args))

            return nemo_relay.ToolExecutionInterceptOutcome(
                result.result, annotation=result.annotation
            )

        name = "sealed_execution_" + uuid.uuid4().hex
        nemo_relay.intercepts.register_tool_execution(name, 10, intercept)
        self.addCleanup(nemo_relay.intercepts.deregister_tool_execution, name)

    async def test_sealed_mode_pinned_and_passive_reopen(self):
        for mode in (durable.Mode.PLAIN, durable.Mode.RISK, "sealed"):
            with self.subTest(mode=mode):
                with self.assertRaises(ValueError):
                    durable.Owner.open(replace(self.config, mode=mode))
        for role in ("owner", "authority", "receiver"):
            self.assertEqual(
                self.read(role, "SELECT mode FROM durable_identity"),
                [("sealed",)],
            )
        reopened = durable.Owner.open(self.config)
        permit = self.grant._permit
        self.assertEqual(reopened.recover(self.host, permit), Recovery("UNKNOWN"))
        args = {"amount": self.host.binding.amount}
        result = await reopened.execute(permit, self.host, args)
        self.assertFalse(result.result["committed"])
        self.assertIsNone(reopened._admit(
            permit, self.host, args, _check=(self.grant, self.grant.ref)
        ))
        self.assert_unspent()
        self.assertEqual(await self.execute(), {"committed": True})
        self.assertEqual(self.rows(), [self.expected()])
        self.assertEqual(reopened.recover(self.host, permit).state, "COMMITTED")

    async def _assert_dropped_table_denies(self, table):
        reopened = durable.Owner.open(self.config)
        self.write("owner", "DROP TABLE " + table)
        with self.assertRaises(Conflict):
            durable.Owner.open(self.config)
        with self.assertRaises(ValueError):
            durable.Owner.open(replace(self.config, mode=durable.Mode.PLAIN))
        for owner in (reopened, self.owner._owner):
            result = await owner.execute(
                self.grant._permit, self.host, {"amount": self.host.binding.amount}
            )
            self.assertFalse(result.result["committed"])
        self.assertEqual(await self.execute(), {"committed": False})
        self.assert_unspent()

    async def test_drop_only_sealed_counter_cannot_downgrade(self):
        await self._assert_dropped_table_denies("sealed_counter")

    async def test_drop_only_sealed_envelope_cannot_downgrade(self):
        await self._assert_dropped_table_denies("sealed_envelope")

    async def test_missing_current_counter_blocks_admission(self):
        self.write("owner", "DELETE FROM sealed_counter")
        with self.assertRaises(Conflict):
            durable.Owner.open(self.config)
        self.assertEqual(await self.execute(), {"committed": False})
        self.assert_unspent()

    async def test_mode_metadata_mismatch_fails_closed(self):
        self.write("owner", "UPDATE durable_identity SET mode='plain'")
        for mode in (durable.Mode.PLAIN, durable.Mode.SEALED):
            with self.assertRaises(ValueError):
                durable.Owner.open(replace(self.config, mode=mode))
        with self.assertRaises(ValueError):
            self.owner._commit(self.grant, self.host, {"ref": self.grant.ref})
        self.assert_unspent()

    async def test_provisioners_require_exact_mode_before_creating_files(self):
        with tempfile.TemporaryDirectory() as directory:
            config = replace(self.config, directory=Path(directory))
            with self.assertRaises(ValueError):
                durable.Owner.create(config)
            for mode in (durable.Mode.PLAIN, durable.Mode.RISK, "sealed"):
                with self.assertRaises(ValueError):
                    SealedOwner.create(replace(config, mode=mode))
            self.assertEqual(list(config.directory.iterdir()), [])

    async def test_native_exact_commit_replay_and_passive_receipt(self):
        self.guard()
        self.assertEqual(await self.execute(), {"committed": True})
        self.assertEqual(self.seen, [{"ref": self.grant.ref}])
        self.assertEqual(self.rows(), [self.expected()])
        self.assertIs(type(self.rows()[0][-1]), int)
        self.assertEqual(
            self.tokens(), [(self.grant._permit.token_id, "consumed")]
        )
        self.assertEqual(
            self.read("owner", "SELECT state FROM work"), [("UNKNOWN",)]
        )
        self.assertEqual(
            self.owner.recover(self.host),
            Recovery("COMMITTED", durable.Receipt(*self.expected())),
        )
        self.assertEqual(await self.execute(), {"committed": False})
        self.assertEqual(self.rows(), [self.expected()])

    async def test_native_request_rewrite_to_other_valid_ref(self):
        other = self.approval("other")
        other_grant = self.owner.issue(other, "other synthetic note")
        self.guard()
        self.rewrite({"ref": other_grant.ref})
        self.middleware()
        self.assertEqual(await self.execute(), {"committed": False})
        self.assertEqual(self.seen, [{"ref": self.grant.ref}])
        self.assertEqual(self.rewrites, [{"ref": self.grant.ref}])
        self.assertEqual(self.results, [{"committed": False}])
        self.assertEqual(self.rows(), [])
        self.assertEqual(
            self.tokens(),
            [(self.grant._permit.token_id, "issued"),
             (other_grant._permit.token_id, "issued")],
        )
        self.assertEqual(
            await self.execute(other_grant, other), {"committed": True}
        )
        self.assertEqual(self.rows(), [self.expected(other, other_grant)])

    async def test_native_request_rewrite_to_extra_fields(self):
        self.guard()
        self.rewrite({
            "ref": self.grant.ref, "amount": 7, "approved": True,
            "work_id": self.host.work_id,
        })
        self.assertEqual(await self.execute(), {"committed": False})
        self.assertEqual(self.seen, [{"ref": self.grant.ref}])
        self.assertEqual(len(self.rewrites), 1)
        self.assert_unspent()

    async def test_native_execution_rewrite_after_request(self):
        self.guard()
        self.rewrite({"ref": self.grant.ref})
        self.middleware(replacement={"ref": "0" * 64})
        self.assertEqual(await self.execute(), {"committed": False})
        self.assertEqual(self.seen, [{"ref": self.grant.ref}])
        self.assertEqual(self.rewrites, [{"ref": self.grant.ref}])
        self.assertEqual(self.results, [{"committed": False}])
        self.assert_unspent()

    async def test_native_execution_rejects_numeric_ref(self):
        self.middleware(replacement={"ref": 7})
        self.assertEqual(await self.execute(), {"committed": False})
        self.assert_unspent()

    async def test_initial_wrong_shapes_never_enter_relay(self):
        self.guard()
        for args in (
            {}, {"amount": 7}, {"ref": True}, {"ref": 7},
            {"ref": self.grant.ref, "amount": 7},
            {"ref": "a" * 63}, {"ref": "A" * 64},
            {"ref": "a" * 64 + "\n"}, {"ref": ["a" * 64]},
            {"ref": None}, {"reference": self.grant.ref},
        ):
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    await self.execute(args=args)
        self.assertEqual(self.seen, [])
        self.assert_unspent()

    async def test_cross_work_changed_host_and_fabricated_handle(self):
        other = self.approval("other-work")
        other_grant = self.owner.issue(other, "other")
        for grant, host, ref in (
            (self.grant, other, self.grant.ref),
            (self.grant, self.host, other_grant.ref),
            (other_grant, self.host, other_grant.ref),
            (replace(self.grant), self.host, self.grant.ref),
            (replace(self.grant, ref=other_grant.ref), self.host, other_grant.ref),
            (replace(self.grant, _permit=other_grant._permit),
             self.host, self.grant.ref),
            (replace(self.grant, _digest="0" * 64), self.host, self.grant.ref),
            (self.grant, replace(self.host, binding=replace(
                self.host.binding, amount=8)), self.grant.ref),
            (self.grant, replace(self.host, binding=replace(
                self.host.binding, subject="other")), self.grant.ref),
        ):
            self.assertEqual(
                await self.execute(grant, host, {"ref": ref}),
                {"committed": False},
            )
        self.assertEqual(self.rows(), [])
        self.assertEqual([s for _, s in self.tokens()], ["issued", "issued"])
        self.assertEqual(await self.execute(), {"committed": True})

    async def test_native_concurrent_continuations_one_physical_row(self):
        self.guard()
        self.middleware(concurrent=True)
        await self.execute()
        self.assertEqual(self.seen, [{"ref": self.grant.ref}])
        self.assertCountEqual(
            self.results, [{"committed": True}, {"committed": False}]
        )
        self.assertEqual(self.rows(), [self.expected()])
        self.assertEqual(
            self.tokens(), [(self.grant._permit.token_id, "consumed")]
        )

    async def test_threaded_final_admission_one_physical_row(self):
        barrier = threading.Barrier(2, timeout=10)

        def invoke():
            barrier.wait()
            return self.owner._commit(
                self.grant, self.host, {"ref": self.grant.ref}
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(invoke) for _ in range(2)]
            results = [future.result(timeout=20) for future in futures]
        self.assertCountEqual(results, [True, False])
        self.assertEqual(self.rows(), [self.expected()])

    async def test_real_subscriber_observes_reference_without_note(self):
        events = []

        def capture(event):
            events.append(event_snapshot(event))

        name = "sealed_events_" + uuid.uuid4().hex
        nemo_relay.subscribers.register(name, capture)
        try:
            self.guard()
            self.rewrite({"ref": self.grant.ref})
            result = await self.execute()
            await nemo_relay.subscribers.flush_async()
        finally:
            nemo_relay.subscribers.deregister(name)

        self.assertEqual(result, {"committed": True})
        self.assertEqual(self.rows(), [self.expected()])
        self.assertEqual(self.seen, [{"ref": self.grant.ref}])
        self.assertEqual(self.rewrites, [{"ref": self.grant.ref}])
        self.assertTrue(events, "no native subscriber event captured")
        rendered = "\n".join(events)
        self.assertIn(TOOL, rendered)
        self.assertIn(self.grant.ref, rendered)
        self.assertIn("ref", rendered)
        self.assertNotIn(self.note, rendered)
        self.assertNotIn(self.grant._permit.signed_token, rendered)
        self.assertNotIn(self.config.secret, rendered)
        self.assertNotIn(self.note, repr(result))
        self.assertNotIn(self.note, repr(self.grant))

    async def test_exact_canonical_aad_and_envelope_commitment(self):
        ref, work, epoch, nonce, aad, ciphertext, stored_digest = self.envelope()
        token = deserialize_token(self.grant._permit.signed_token)
        b = self.host.binding
        expected = {
            "version": 1,
            "namespace": self.config.namespace,
            "generation": self.config.generation,
            "work_id": self.host.work_id,
            "subject": b.subject,
            "recipient": "local-synthetic-ledger-v1",
            "scope": b.scope,
            "tool": TOOL,
            "call_id": b.call_id,
            "args_digest": digest(canonical({"amount": 7})),
            "epoch": 0,
            "policy_digest": digest(canonical({"policy": POLICY})),
            "manual_policy": "manual-owner-epoch-aes256gcm-v1",
            "token_id": token.token_id,
            "permit_digest": digest(
                self.grant._permit.signed_token.encode("utf-8")
            ),
            "expires_at": token.expires_at,
            "ref": self.grant.ref,
        }
        self.assertEqual(aad, canonical(expected))
        self.assertEqual((ref, work, epoch), (self.grant.ref, "work-001", 0))
        self.assertEqual(nonce, (1).to_bytes(12, "big"))
        self.assertEqual(self.counters(), [(0, 1)])
        self.assertEqual(
            len(ciphertext),
            len(canonical({"amount": 7, "note": self.note})) + 16,
        )
        commitment = sha256(b"sealed-envelope-v1\x00")
        for part in (nonce, aad, ciphertext):
            commitment.update(len(part).to_bytes(8, "big"))
            commitment.update(part)
        self.assertEqual(stored_digest, commitment.hexdigest())
        self.assertEqual(stored_digest, self.grant._digest)
        self.assertNotIn(self.note.encode(), aad)
        self.assertNotIn(self.note.encode(), ciphertext)

    async def test_no_note_or_host_secret_in_sqlite_files(self):
        self.assertEqual(await self.execute(), {"committed": True})
        for path in self.root.iterdir():
            if path.is_file():
                contents = path.read_bytes()
                self.assertNotIn(self.note.encode(), contents)
                self.assertNotIn(self.config.secret.encode(), contents)

    async def test_persistent_envelope_tampering_blocks_before_consumption(self):
        original = self.envelope()
        ref, work, epoch, nonce, aad, ciphertext, stored_digest = original
        altered_aad = json.loads(aad)
        altered_aad["recipient"] = "another-receiver"
        changes = (
            ("ref", "e" * 64),
            ("work_id", work + "-changed"),
            ("epoch", epoch + 1),
            ("nonce", (2).to_bytes(12, "big")),
            ("aad", canonical(altered_aad)),
            ("ciphertext", bytes([ciphertext[0] ^ 1]) + ciphertext[1:]),
            ("ciphertext", ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])),
            ("digest", "0" * 64),
        )
        columns = ("ref", "work_id", "epoch", "nonce", "aad", "ciphertext", "digest")
        for column, changed in changes:
            with self.subTest(column=column):
                self.assertEqual(self.write(
                    "owner", "UPDATE sealed_envelope SET " + column + " = ?",
                    (changed,),
                ), 1)
                self.assertEqual(await self.execute(), {"committed": False})
                self.assert_unspent()
                self.write(
                    "owner", "UPDATE sealed_envelope SET " + column + " = ?",
                    (original[columns.index(column)],),
                )
        self.assertEqual(self.envelope(), original)
        self.assertEqual(await self.execute(), {"committed": True})

    async def test_recomputed_public_digest_cannot_replace_host_commitment(self):
        _, _, _, nonce, aad, ciphertext, _ = self.envelope()
        changed = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
        self.write(
            "owner",
            "UPDATE sealed_envelope SET ciphertext = ?, digest = ?",
            (changed, sealed._commitment(nonce, aad, changed)),
        )
        self.assertEqual(await self.execute(), {"committed": False})
        self.assert_unspent()

    async def test_missing_envelope_cannot_consume(self):
        self.write("owner", "DELETE FROM sealed_envelope")
        self.assertEqual(await self.execute(), {"committed": False})
        self.assert_unspent()

    async def test_authenticated_decryption_rejects_wrong_key(self):
        original = self.owner._cipher
        self.owner._cipher = AESGCM(AESGCM.generate_key(bit_length=256))
        try:
            self.assertEqual(await self.execute(), {"committed": False})
            self.assert_unspent()
        finally:
            self.owner._cipher = original
        self.assertEqual(await self.execute(), {"committed": True})

    async def test_real_aead_authenticated_malformed_payloads_fail_closed(self):
        # Fixture-only injection before encryption. Each sample receives a
        # fresh reserved nonce, real tag and genuine host commitment.
        samples = (
            b'{"amount":7.0,"note":"x"}',
            b'{"amount":true,"note":"x"}',
            b'{"amount":8,"note":"x"}',
            b'{"amount":7,"note":null}',
            b'{"amount":7,"note":1}',
            b'{"amount":7,"note":"x","extra":1}',
            b'{"amount":7,"amount":7,"note":"x"}',
            b'{"note":"x","amount":7}',
            b'{"amount":7}',
            b'{"amount":7,"note":"\xff"}',
            b'not-json',
        )
        for index, raw in enumerate(samples):
            host = self.approval("bad-" + str(index))
            with patch.object(sealed, "_payload", return_value=raw):
                grant = self.owner.issue(host, "fixture")
            with self.subTest(index=index):
                self.assertEqual(
                    await self.execute(grant, host), {"committed": False}
                )
        self.assertEqual(self.rows(), [])
        self.assertEqual([s for _, s in self.tokens()], ["issued"] * 12)
        self.assertEqual(self.counters(), [(0, 12)])
        self.assertEqual(await self.execute(), {"committed": True})

    async def test_payload_size_exact_boundary_and_arbitrary_note(self):
        overhead = len(canonical({"amount": 7, "note": ""}))
        note = "a" * (sealed.MAX_PLAINTEXT - overhead)
        host = self.approval("full")
        grant = self.owner.issue(host, note)
        self.assertEqual(len(self.envelope(grant)[5]), 65536 + 16)
        self.assertEqual(await self.execute(grant, host), {"committed": True})

        for invalid in (note + "x", "\U0001f642" * 20000, 7, True, None, "\ud800"):
            with self.assertRaises(ValueError):
                self.owner.issue(self.approval("oversize"), invalid)
        self.assertEqual(self.counters(), [(0, 2)])

        arbitrary = 'line\n\x00"\\\u03bb\U0001f642'
        other = self.approval("unicode", 100)
        other_grant = self.owner.issue(other, arbitrary)
        self.assertEqual(
            await self.execute(other_grant, other), {"committed": True}
        )
        self.assertEqual(
            self.rows(),
            [self.expected(host, grant), self.expected(other, other_grant)],
        )

    async def test_invalid_host_amount_and_policy_never_issue(self):
        for changes in (
            {"amount": True}, {"amount": 7.0}, {"amount": 0},
            {"amount": 101}, {"epoch": False}, {"policy": "other"},
            {"tool": "other"}, {"scope": "other"}, {"subject": ""},
        ):
            changed = replace(
                self.host, binding=replace(self.host.binding, **changes)
            )
            with self.assertRaises(ValueError):
                self.owner.issue(changed, "fixture")
        self.assertEqual(self.counters(), [(0, 1)])
        self.assert_unspent()

    async def test_rotation_native_positive_controls_and_stale_denial(self):
        first_cipher = self.owner._cipher
        self.assertEqual(await self.execute(), {"committed": True})
        stale_host = self.approval("stale", 8)
        stale = self.owner.issue(stale_host, "old epoch")
        self.assertEqual(self.owner.rotate(), 1)
        self.assertIsNot(self.owner._cipher, first_cipher)
        self.assertEqual(self.owner.epoch, 1)
        self.assertEqual(
            self.read("owner", "SELECT epoch FROM owner_epoch"), [(1,)]
        )
        self.assertEqual(
            await self.execute(stale, stale_host), {"committed": False}
        )
        with self.assertRaises(ValueError):
            self.owner.issue(stale_host, "old epoch")

        new_host = self.approval("fresh", 9)
        new = self.owner.issue(new_host, "new epoch")
        self.assertEqual(self.envelope(new)[3], (1).to_bytes(12, "big"))
        self.assertEqual(self.counters(), [(0, 2), (1, 1)])
        self.assertEqual(await self.execute(new, new_host), {"committed": True})
        self.assertEqual(
            self.rows(), [self.expected(), self.expected(new_host, new)]
        )
        self.assertEqual(
            [s for _, s in self.tokens()], ["consumed", "issued", "consumed"]
        )
        self.assertEqual(self.owner.recover(self.host).state, "COMMITTED")
        self.assertEqual(self.owner.recover(stale_host), Recovery("UNKNOWN"))

    async def test_rotation_between_native_guard_and_final_callback(self):
        self.guard()
        self.middleware(before=self.owner.rotate)
        self.assertEqual(await self.execute(), {"committed": False})
        self.assertEqual(self.seen, [{"ref": self.grant.ref}])
        self.assertEqual(self.results, [{"committed": False}])
        self.assertEqual(self.owner.epoch, 1)
        self.assert_unspent()

    async def test_rotation_failure_permanently_closes_host(self):
        with patch.object(
            sealed, "AESGCM", autospec=True
        ) as factory:
            factory.generate_key.side_effect = RuntimeError("key unavailable")
            with self.assertRaisesRegex(RuntimeError, "key unavailable"):
                self.owner.rotate()

        self.assertIsNone(self.owner._cipher)
        self.assertEqual(
            self.read("owner", "SELECT epoch FROM owner_epoch"), [(1,)]
        )
        self.assertEqual(await self.execute(), {"committed": False})
        with self.assertRaises(RuntimeError):
            self.owner.rotate()
        with self.assertRaises(RuntimeError):
            self.owner.issue(self.host, "fixture")
        self.assert_unspent()

    async def test_failed_durable_advance_also_discards_old_key(self):
        with patch.object(
            self.owner._owner, "advance_epoch",
            side_effect=RuntimeError("advance unavailable"),
        ):
            with self.assertRaisesRegex(RuntimeError, "advance unavailable"):
                self.owner.rotate()
        self.assertIsNone(self.owner._cipher)
        self.assertEqual(await self.execute(), {"committed": False})
        self.assert_unspent()

    async def test_small_cap_and_fresh_epoch_counter(self):
        with tempfile.TemporaryDirectory() as directory:
            config = replace(
                self.config, directory=Path(directory), generation=uuid.uuid4().hex
            )
            owner = SealedOwner.create(config, attempt_limit=2)

            def approval(index):
                return Approval(
                    "cap-" + str(index),
                    Binding("fixture", uuid.uuid4().hex, owner.epoch, 7),
                )

            owner.issue(approval(1), "first")
            owner.issue(approval(2), "second")
            with self.assertRaises(OverflowError):
                owner.issue(approval(3), "third")

            path = config.directory / "durable-owner.sqlite"
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(
                    db.execute(
                        "SELECT epoch, attempts FROM sealed_counter"
                    ).fetchall(), [(0, 2)],
                )
                self.assertEqual(
                    db.execute(
                        "SELECT nonce FROM sealed_envelope ORDER BY rowid"
                    ).fetchall(),
                    [((1).to_bytes(12, "big"),), ((2).to_bytes(12, "big"),)],
                )
                self.assertEqual(
                    db.execute("SELECT count(*) FROM work").fetchone(), (2,)
                )

            self.assertEqual(owner.rotate(), 1)
            host = approval(4)
            grant = owner.issue(host, "new key")
            result = await owner.execute(grant, host, {"ref": grant.ref})
            self.assertEqual(result.result, {"committed": True})
            with closing(sqlite3.connect(
                config.directory / "durable-receiver.sqlite"
            )) as db:
                self.assertEqual(
                    db.execute("SELECT work_id, amount FROM ledger").fetchall(),
                    [("cap-4", 7)],
                )

    async def test_invalid_attempt_limits_rejected_before_provision(self):
        for limit in (0, -1, True, 1.0, (1 << 20) + 1):
            with self.assertRaises(ValueError):
                SealedOwner.create(self.config, attempt_limit=limit)

    async def test_failed_issue_burns_committed_nonce(self):
        host = self.approval("failed-issue")
        with patch.object(
            durable, "build_token", side_effect=RuntimeError("issue stopped")
        ):
            with self.assertRaisesRegex(RuntimeError, "issue stopped"):
                self.owner.issue(host, "fixture")
        self.assertEqual(self.counters(), [(0, 2)])
        self.assertEqual(self.owner.recover(host), Recovery("UNKNOWN"))
        other = self.approval("after-failure")
        grant = self.owner.issue(other, "fixture")
        self.assertEqual(self.envelope(grant)[3], (3).to_bytes(12, "big"))
        self.assertEqual(await self.execute(grant, other), {"committed": True})
        self.assertEqual(self.rows(), [self.expected(other, grant)])

    async def test_lost_encryption_burns_nonce_before_native_encrypt(self):
        real = self.owner._cipher
        observations = []

        class LostEncryption:
            def encrypt(inner, nonce, raw, aad):
                observations.append((nonce, self.counters()))
                real.encrypt(nonce, raw, aad)
                raise RuntimeError("lost encryption result")

        host = self.approval("lost-encryption")
        self.owner._cipher = LostEncryption()
        try:
            with self.assertRaisesRegex(RuntimeError, "lost encryption result"):
                self.owner.issue(host, "fixture")
        finally:
            self.owner._cipher = real

        self.assertEqual(
            observations, [((2).to_bytes(12, "big"), [(0, 2)])]
        )
        self.assertEqual(
            self.read("owner", "SELECT count(*) FROM sealed_envelope"), [(1,)]
        )
        self.assertEqual(self.owner.recover(host), Recovery("UNKNOWN"))
        other = self.approval("after-lost")
        grant = self.owner.issue(other, "fixture")
        self.assertEqual(self.envelope(grant)[3], (3).to_bytes(12, "big"))
        self.assertEqual(await self.execute(grant, other), {"committed": True})

    async def test_failed_publication_burns_nonce_and_preserves_work_fence(self):
        self.write(
            "owner",
            "CREATE TRIGGER reject_envelope BEFORE INSERT ON sealed_envelope "
            "BEGIN SELECT RAISE(ABORT, 'publication stopped'); END",
        )
        host = self.approval("lost-publication")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "publication stopped"):
            self.owner.issue(host, "fixture")
        self.write("owner", "DROP TRIGGER reject_envelope")
        self.assertEqual(self.counters(), [(0, 2)])
        self.assertEqual(self.owner.recover(host), Recovery("UNKNOWN"))
        with self.assertRaises(Conflict):
            self.owner.issue(host, "fixture")
        self.assertEqual(self.counters(), [(0, 3)])
        other = self.approval("after-publication")
        grant = self.owner.issue(other, "fixture")
        self.assertEqual(self.envelope(grant)[3], (4).to_bytes(12, "big"))
        self.assertEqual(self.rows(), [])

    async def test_missing_counter_fails_closed(self):
        self.write("owner", "DELETE FROM sealed_counter")
        with self.assertRaises(Conflict):
            self.owner.issue(self.approval("no-counter"), "fixture")
        self.assertEqual(self.counters(), [])
        self.assert_unspent()

    async def test_revocation_and_expiry_precede_decryption(self):
        expired_host = self.approval("expired")
        expired = self.owner.issue(expired_host, "fixture")
        self.assertTrue(self.owner.revoke(self.grant, self.host))
        with patch.object(
            self.owner, "_verify", side_effect=AssertionError("late check")
        ) as verify:
            self.assertEqual(await self.execute(), {"committed": False})
            with advanced_authority_clock():
                self.assertEqual(
                    await self.execute(expired, expired_host),
                    {"committed": False},
                )
            verify.assert_not_called()
        self.assertEqual(
            [s for _, s in self.tokens()], ["revoked", "expired"]
        )
        self.assertEqual(self.rows(), [])

    async def test_hook_is_inside_writer_after_validation_before_consumption(self):
        observations = []
        original = self.owner._verify

        def inspect(db, grant, host, ref):
            observations.append((
                db.in_transaction,
                db.execute("SELECT state FROM work").fetchone(),
                self.tokens(),
            ))
            return original(db, grant, host, ref)

        with patch.object(self.owner, "_verify", side_effect=inspect):
            self.assertEqual(await self.execute(), {"committed": True})
        self.assertEqual(
            observations,
            [(True, ("ISSUED",), [(self.grant._permit.token_id, "issued")])],
        )
        self.assertEqual(self.rows(), [self.expected()])

    async def test_hook_false_and_exception_leave_authority_unspent(self):
        for value in (False, None, 1):
            with patch.object(self.owner, "_verify", return_value=value):
                self.assertEqual(await self.execute(), {"committed": False})
                self.assert_unspent()

        with patch.object(
            self.owner, "_verify", side_effect=RuntimeError("verification stopped")
        ):
            with self.assertRaisesRegex(RuntimeError, "verification stopped"):
                self.owner._commit(
                    self.grant, self.host, {"ref": self.grant.ref}
                )
        self.assert_unspent()
        self.assertEqual(await self.execute(), {"committed": True})

    async def test_receiver_failure_remains_unknown_without_retry(self):
        self.write(
            "receiver",
            "CREATE TRIGGER receiver_fault BEFORE INSERT ON ledger "
            "BEGIN SELECT RAISE(IGNORE); END",
        )
        with self.assertRaisesRegex(Conflict, "receiver insert failed"):
            await self.execute()
        self.write("receiver", "DROP TRIGGER receiver_fault")
        self.assertEqual(self.rows(), [])
        self.assertEqual(
            self.tokens(), [(self.grant._permit.token_id, "consumed")]
        )
        self.assertEqual(
            self.read("owner", "SELECT state FROM work"), [("UNKNOWN",)]
        )
        self.assertEqual(self.owner.recover(self.host), Recovery("UNKNOWN"))
        self.assertEqual(await self.execute(), {"committed": False})
        self.assertEqual(self.rows(), [])

    async def test_consumption_before_failed_marker_remains_unknown(self):
        self.write(
            "owner",
            "CREATE TRIGGER fail_marker BEFORE UPDATE OF state ON work "
            "WHEN NEW.state = 'UNKNOWN' BEGIN "
            "SELECT RAISE(ABORT, 'marker failed'); END",
        )
        with self.assertRaisesRegex(sqlite3.IntegrityError, "marker failed"):
            self.owner._commit(self.grant, self.host, {"ref": self.grant.ref})
        self.write("owner", "DROP TRIGGER fail_marker")
        self.assertEqual(self.rows(), [])
        self.assertEqual(
            self.tokens(), [(self.grant._permit.token_id, "consumed")]
        )
        self.assertEqual(
            self.read("owner", "SELECT state FROM work"), [("ISSUED",)]
        )
        self.assertEqual(self.owner.recover(self.host), Recovery("UNKNOWN"))
        self.assertEqual(await self.execute(), {"committed": False})

    async def test_exclusive_fresh_provision_and_no_sealed_reopen(self):
        with self.assertRaises(FileExistsError):
            SealedOwner.create(self.config)
        with self.assertRaises(TypeError):
            SealedOwner(self.config)
        self.assertFalse(hasattr(SealedOwner, "open"))
        self.assertFalse(hasattr(self.owner, "owner"))
        self.assertFalse(hasattr(self.owner, "key"))
        self.assertNotIn(self.config.secret, repr(self.owner))
        self.assertNotIn(self.grant._permit.signed_token, repr(self.grant))
        self.assert_unspent()


if __name__ == "__main__":
    unittest.main()

