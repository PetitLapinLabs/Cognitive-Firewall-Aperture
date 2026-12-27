import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
import secrets
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch
import uuid

import nemo_relay

from authority import (
    SQLiteUsedTokenStore,
    build_token,
    deserialize_token,
    serialize_token,
)
import durable_boundary as durable
from durable_boundary import (
    Approval,
    Config,
    Conflict,
    Owner,
    Permit,
    Receipt,
    Recovery,
)
from relay_boundary import Binding, KEY_ID, POLICY, TOOL, initial_guard
from test_relay_boundary import advanced_authority_clock


class DurableBoundaryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.config = Config(
            directory=self.root,
            namespace="fixture-owner",
            generation=uuid.uuid4().hex,
            secret=secrets.token_hex(32),
        )
        self.owner = Owner.create(self.config)
        self.host = Approval(
            work_id="work-001",
            binding=Binding(
                subject="fixture-subject",
                call_id=uuid.uuid4().hex,
                epoch=self.owner.epoch,
                amount=7,
            ),
        )
        self.permit = self.owner.issue(self.host)
        self.guard_seen = []
        self.rewrites = 0
        self.next_calls = 0
        self.results = []

        check = initial_guard(self.host.binding)

        def guard(tool_name, args):
            if tool_name == TOOL:
                self.guard_seen.append(dict(args))
            return check(tool_name, args)

        name = "durable_guard_" + uuid.uuid4().hex
        nemo_relay.guardrails.register_tool_conditional_execution(
            name, 10, guard
        )
        self.addCleanup(
            nemo_relay.guardrails.deregister_tool_conditional_execution,
            name,
        )

    def read(self, filename, sql, parameters=()):
        uri = (self.root / filename).as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            return db.execute(sql, parameters).fetchall()

    def rows(self):
        return self.read(
            "durable-receiver.sqlite",
            "SELECT namespace, work_id, digest, token_id, call_id, amount "
            "FROM ledger ORDER BY rowid",
        )

    def work_rows(self):
        return self.read(
            "durable-owner.sqlite",
            "SELECT namespace, work_id, digest, call_id, token_id, state "
            "FROM work ORDER BY rowid",
        )

    def tokens(self):
        return self.read(
            "durable-authority.sqlite",
            "SELECT token_id, status FROM token_status ORDER BY rowid",
        )

    def expected(self, host=None, permit=None):
        host = self.host if host is None else host
        permit = self.permit if permit is None else permit
        return (
            self.config.namespace,
            host.work_id,
            deserialize_token(permit.signed_token).payload_hash,
            permit.token_id,
            host.binding.call_id,
            host.binding.amount,
        )

    def other(self, work_id="work-002", **changes):
        fields = {
            "call_id": uuid.uuid4().hex,
            "epoch": self.owner.epoch,
        }
        fields.update(changes)
        return Approval(work_id, replace(self.host.binding, **fields))

    async def guarded(self, *, owner=None, host=None, permit=None, args=None):
        return await (self.owner if owner is None else owner).execute(
            self.permit if permit is None else permit,
            self.host if host is None else host,
            {"amount": 7} if args is None else args,
        )

    def rewrite(self, replacement):
        def change(tool_name, args):
            if tool_name != TOOL:
                return args
            self.rewrites += 1
            return dict(replacement)

        name = "durable_rewrite_" + uuid.uuid4().hex
        nemo_relay.intercepts.register_tool_request(name, 10, False, change)
        self.addCleanup(nemo_relay.intercepts.deregister_tool_request, name)

    def middleware(self, *, concurrent=False, before=None, lose_response=False):
        async def intercept(context, next_call):
            if before is not None:
                before()

            async def invoke(args):
                self.next_calls += 1
                result = await next_call(args)
                self.results.append(dict(result.result))
                return result

            if concurrent:
                first, second = await asyncio.gather(
                    invoke(dict(context.args)),
                    invoke(dict(context.args)),
                )
                result = second
            else:
                result = await invoke(context.args)

            if lose_response:
                return nemo_relay.ToolExecutionInterceptOutcome(
                    {"acknowledgement": "unavailable"},
                    annotation=result.annotation,
                )

            return nemo_relay.ToolExecutionInterceptOutcome(
                result.result, annotation=result.annotation
            )

        name = "durable_execution_" + uuid.uuid4().hex
        nemo_relay.intercepts.register_tool_execution(name, 10, intercept)
        self.addCleanup(nemo_relay.intercepts.deregister_tool_execution, name)

    async def test_native_guard_then_rewrite_denied(self):
        self.rewrite({"amount": 8})
        result = await self.guarded()
        self.assertEqual(result.result, {"committed": False})
        self.assertEqual(self.guard_seen, [{"amount": 7}])
        self.assertEqual(self.rewrites, 1)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.tokens(), [(self.permit.token_id, "issued")])
        self.assertEqual(self.work_rows()[0][-1], "ISSUED")

    async def test_native_initial_guard_precedes_rewrite(self):
        self.rewrite({"amount": 7})
        self.middleware()
        with self.assertRaisesRegex(
            RuntimeError,
            r"^guardrail rejected: initial arguments outside approval$",
        ):
            await self.guarded(args={"amount": 8})
        self.assertEqual(self.guard_seen, [{"amount": 8}])
        self.assertEqual(self.rewrites, 0)
        self.assertEqual(self.next_calls, 0)
        self.assertEqual(self.rows(), [])

    async def test_native_final_work_and_owner_fields_cannot_authorize(self):
        self.rewrite({
            "amount": 7,
            "work_id": self.host.work_id,
            "namespace": self.config.namespace,
            "call_id": self.host.binding.call_id,
            "token_id": self.permit.token_id,
            "approved": True,
        })
        result = await self.guarded()
        self.assertEqual(result.result, {"committed": False})
        self.assertEqual(self.guard_seen, [{"amount": 7}])
        self.assertEqual(self.rewrites, 1)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.tokens(), [(self.permit.token_id, "issued")])

    async def test_native_final_float_denied(self):
        self.rewrite({"amount": 7.0})
        result = await self.guarded()
        self.assertEqual(result.result, {"committed": False})
        self.assertEqual(self.rows(), [])

    async def test_exact_commit_direct_reopen_and_stable_work_fence(self):
        result = await self.guarded()
        self.assertEqual(result.result, {"committed": True})
        self.assertEqual(self.rows(), [self.expected()])
        self.assertEqual(self.tokens(), [(self.permit.token_id, "consumed")])
        self.assertEqual(self.work_rows()[0][-1], "UNKNOWN")

        reopened = Owner.open(self.config)
        self.assertEqual(
            reopened.recover(self.host, self.permit),
            Recovery("COMMITTED", Receipt(*self.expected())),
        )
        replay = await self.guarded(owner=reopened)
        self.assertEqual(replay.result, {"committed": False})

        for changed in (
            self.host,
            self.other(self.host.work_id),
            self.other(self.host.work_id, amount=8),
            self.other(self.host.work_id, subject="another-subject"),
        ):
            with self.subTest(changed=changed):
                with self.assertRaises(Conflict):
                    reopened.issue(changed)

        epoch = reopened.advance_epoch()
        changed = self.other(self.host.work_id, epoch=epoch)
        with self.assertRaises(Conflict):
            Owner.open(self.config).issue(changed)

        self.assertEqual(self.rows(), [self.expected()])
        self.assertEqual(self.tokens(), [(self.permit.token_id, "consumed")])
        self.assertEqual(len(self.work_rows()), 1)

        distinct = self.other(epoch=epoch)
        second_permit = reopened.issue(distinct)
        second = await self.guarded(
            owner=reopened, host=distinct, permit=second_permit
        )
        self.assertEqual(second.result, {"committed": True})
        self.assertEqual(
            self.rows(),
            [self.expected(), self.expected(distinct, second_permit)],
        )
        self.assertEqual(
            self.tokens(),
            [
                (self.permit.token_id, "consumed"),
                (second_permit.token_id, "consumed"),
            ],
        )

    async def test_open_before_execution_preserves_exact_grant(self):
        reopened = Owner.open(self.config)
        with self.assertRaises(Conflict):
            reopened.issue(self.other(self.host.work_id))
        result = await self.guarded(owner=reopened)
        self.assertEqual(result.result, {"committed": True})
        self.assertEqual(self.rows(), [self.expected()])

    async def test_distinct_work_cannot_reuse_reserved_call(self):
        changed = replace(self.host, work_id="another-work")
        with self.assertRaises(Conflict):
            Owner.open(self.config).issue(changed)
        self.assertEqual(len(self.work_rows()), 1)
        self.assertEqual(len(self.tokens()), 1)

    async def test_independently_signed_other_token_is_not_published_grant(self):
        b = self.host.binding
        original = deserialize_token(self.permit.signed_token)
        fresh = build_token(
            key_id=KEY_ID,
            agent_id=b.subject,
            intent=b.scope,
            tool_name=TOOL,
            policy_ids=[POLICY],
            payload_hash=original.payload_hash,
            secret=self.config.secret,
        )
        self.assertNotEqual(fresh.token_id, original.token_id)

        # Trusted fixture-only insertion isolates the published-token check.
        store = SQLiteUsedTokenStore(
            str(self.root / "durable-authority.sqlite")
        )
        store.set_issued(fresh)
        other = Permit(self.host, serialize_token(fresh))
        reopened = Owner.open(self.config)
        result = await self.guarded(owner=reopened, permit=other)
        self.assertEqual(result.result, {"committed": False})
        with self.assertRaises(Conflict):
            reopened.recover(self.host, other)
        self.assertEqual(self.rows(), [])
        self.assertEqual(
            self.tokens(),
            [(original.token_id, "issued"), (fresh.token_id, "issued")],
        )

        await self.guarded(owner=reopened)
        replay = await self.guarded(owner=reopened, permit=other)
        self.assertEqual(replay.result, {"committed": False})
        self.assertEqual(self.rows(), [self.expected()])

    async def test_changed_approval_and_permit_cannot_rebind(self):
        for changed in (
            replace(self.host, work_id="other-work"),
            self.other(self.host.work_id),
            self.other(self.host.work_id, subject="other-subject"),
            self.other(self.host.work_id, epoch=1),
            self.other(self.host.work_id, amount=8),
        ):
            altered = replace(self.permit, approval=changed)
            with self.subTest(changed=changed):
                result = await self.guarded(host=changed, permit=altered)
                self.assertEqual(result.result, {"committed": False})
                with self.assertRaises(Conflict):
                    self.owner.recover(changed, altered)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.tokens(), [(self.permit.token_id, "issued")])

    async def test_invalid_fixed_fields_cannot_receive_grant(self):
        for changes in (
            {"scope": "wrong"},
            {"policy": "wrong"},
            {"tool": "wrong"},
            {"amount": True},
            {"amount": 7.0},
            {"epoch": False},
            {"subject": ""},
        ):
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):
                    self.owner.issue(self.other(**changes))
        with self.assertRaises(ValueError):
            self.owner.issue(replace(self.host, work_id=""))
        self.assertEqual(len(self.work_rows()), 1)

    async def test_malformed_or_modified_signed_snapshot_denied(self):
        token = deserialize_token(self.permit.signed_token)
        for value in (
            "",
            "{",
            "null",
            "{}",
            serialize_token(replace(token, signature="0" * 64)),
            serialize_token(replace(token, token_id=uuid.uuid4().hex)),
        ):
            with self.subTest(value=value):
                altered = replace(self.permit, signed_token=value)
                result = await self.guarded(permit=altered)
                self.assertEqual(result.result, {"committed": False})
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.tokens(), [(self.permit.token_id, "issued")])

    async def test_native_concurrent_continuations_one_physical_effect(self):
        self.middleware(concurrent=True)
        await self.guarded()
        self.assertEqual(self.guard_seen, [{"amount": 7}])
        self.assertEqual(self.next_calls, 2)
        self.assertCountEqual(
            self.results,
            [{"committed": True}, {"committed": False}],
        )
        self.assertEqual(self.rows(), [self.expected()])
        self.assertEqual(self.tokens(), [(self.permit.token_id, "consumed")])
        self.assertEqual(len(self.work_rows()), 1)

    async def test_independent_owners_race_for_one_reservation(self):
        owners = [Owner.open(self.config), Owner.open(self.config)]
        approvals = [self.other("racing-work"), self.other("racing-work")]
        barrier = threading.Barrier(2, timeout=10)

        def issue(index):
            barrier.wait()
            try:
                return owners[index].issue(approvals[index])
            except Conflict:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            grants = list(pool.map(issue, range(2)))

        winners = [grant for grant in grants if grant is not None]
        self.assertEqual(len(winners), 1)
        winner = winners[0]
        self.assertEqual(len(self.tokens()), 2)
        self.assertEqual(
            [row[1] for row in self.work_rows()],
            ["work-001", "racing-work"],
        )
        result = await self.guarded(
            owner=Owner.open(self.config),
            host=winner.approval,
            permit=winner,
        )
        self.assertEqual(result.result, {"committed": True})
        self.assertEqual(
            self.rows(), [self.expected(winner.approval, winner)]
        )

    async def test_independent_owner_threads_race_for_one_effect(self):
        owners = [Owner.open(self.config), Owner.open(self.config)]
        barrier = threading.Barrier(2, timeout=10)

        def commit(owner):
            barrier.wait()
            return owner._commit(self.permit, self.host, {"amount": 7})

        # Separate threaded transactions complement the native gather test.
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(commit, owners))

        self.assertCountEqual(results, [True, False])
        self.assertEqual(self.rows(), [self.expected()])
        self.assertEqual(self.tokens(), [(self.permit.token_id, "consumed")])
        self.assertEqual(self.work_rows()[0][-1], "UNKNOWN")

    async def test_revoke_after_native_guard_before_admission(self):
        peer = Owner.open(self.config)

        def revoke():
            self.assertTrue(peer.revoke(self.permit))

        self.middleware(before=revoke)
        result = await self.guarded()
        self.assertEqual(result.result, {"committed": False})
        self.assertEqual(self.guard_seen, [{"amount": 7}])
        self.assertEqual(self.next_calls, 1)
        self.assertEqual(self.tokens(), [(self.permit.token_id, "revoked")])
        self.assertEqual(self.rows(), [])
        self.assertEqual(
            Owner.open(self.config).recover(self.host, self.permit),
            Recovery("REVOKED"),
        )

    async def test_epoch_advance_after_guard_survives_open(self):
        peer = Owner.open(self.config)
        self.middleware(before=peer.advance_epoch)
        result = await self.guarded()
        self.assertEqual(result.result, {"committed": False})
        self.assertEqual(self.guard_seen, [{"amount": 7}])
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.tokens(), [(self.permit.token_id, "issued")])
        self.assertEqual(self.owner.epoch, 1)
        reopened = Owner.open(self.config)
        self.assertEqual(reopened.epoch, 1)
        with self.assertRaises(ValueError):
            reopened.issue(self.host)
        with self.assertRaises(Conflict):
            reopened.issue(self.other(self.host.work_id, epoch=1))

    async def test_expired_exact_grant_denied(self):
        snapshot = self.permit.signed_token
        self.assertEqual(self.tokens(), [(self.permit.token_id, "issued")])

        with advanced_authority_clock():
            result = await self.guarded(owner=Owner.open(self.config))

        self.assertEqual(result.result, {"committed": False})
        self.assertEqual(self.guard_seen, [{"amount": 7}])
        self.assertEqual(self.permit.signed_token, snapshot)
        self.assertEqual(self.tokens(), [(self.permit.token_id, "expired")])
        self.assertEqual(self.rows(), [])
        self.assertEqual(
            self.owner.recover(self.host, self.permit),
            Recovery("EXPIRED"),
        )

    async def test_postcommit_response_erasure_passive_exact_receipt(self):
        self.middleware(lose_response=True)
        result = await self.guarded()
        self.assertEqual(result.result, {"acknowledgement": "unavailable"})
        self.assertEqual(self.next_calls, 1)
        self.assertEqual(self.rows(), [self.expected()])

        reopened = Owner.open(self.config)
        expected = Recovery("COMMITTED", Receipt(*self.expected()))
        with patch.object(
            reopened, "_append", side_effect=AssertionError("unexpected write")
        ), patch.object(
            reopened._store,
            "get_status",
            side_effect=AssertionError("mutating lifecycle lookup"),
        ):
            self.assertEqual(reopened.recover(self.host, self.permit), expected)
            self.assertEqual(reopened.recover(self.host), expected)

        self.assertEqual(self.next_calls, 1)
        self.assertEqual(self.rows(), [self.expected()])
        self.assertEqual(self.tokens(), [(self.permit.token_id, "consumed")])

        changed = replace(
            self.host,
            binding=replace(self.host.binding, amount=8),
        )
        with self.assertRaises(Conflict):
            reopened.recover(changed)
        self.assertEqual(self.rows(), [self.expected()])

    async def test_recover_without_permit_rejects_corrupt_stored_signature(self):
        result = await self.guarded()
        self.assertEqual(result.result, {"committed": True})
        self.assertEqual(self.rows(), [self.expected()])
        token = deserialize_token(self.permit.signed_token)
        first = "1" if token.signature[0] == "0" else "0"
        corrupt = replace(token, signature=first + token.signature[1:])
        with closing(sqlite3.connect(
            self.root / "durable-owner.sqlite"
        )) as db, db:
            changed = db.execute(
                "UPDATE work SET signed_token = ? "
                "WHERE namespace = ? AND work_id = ?",
                (serialize_token(corrupt), self.config.namespace, self.host.work_id),
            )
            self.assertEqual(changed.rowcount, 1)

        with self.assertRaises(Conflict):
            Owner.open(self.config).recover(self.host)
        self.assertEqual(self.rows(), [self.expected()])
        self.assertEqual(self.tokens(), [(self.permit.token_id, "consumed")])

    async def check_receiver_failure(self, trigger, message):
        path = self.root / "durable-receiver.sqlite"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(trigger)
        with self.assertRaisesRegex(Conflict, message):
            await self.guarded()
        self.assertEqual(self.guard_seen, [{"amount": 7}])
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.work_rows()[0][-1], "UNKNOWN")
        self.assertEqual(self.tokens(), [(self.permit.token_id, "consumed")])
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("DROP TRIGGER receiver_fault")
        reopened = Owner.open(self.config)
        self.assertEqual(reopened.recover(self.host), Recovery("UNKNOWN"))
        replay = await self.guarded(owner=reopened)
        self.assertEqual(replay.result, {"committed": False})
        self.assertEqual(self.rows(), [])

    async def test_native_receiver_ignored_insert_stays_unknown(self):
        await self.check_receiver_failure(
            "CREATE TRIGGER receiver_fault BEFORE INSERT ON ledger "
            "BEGIN SELECT RAISE(IGNORE); END",
            "receiver insert failed",
        )

    async def test_injected_stop_after_marker_before_effect_unknown(self):
        # Host-side interruption simulation. No process crash is claimed.
        with patch.object(
            self.owner, "_append", side_effect=RuntimeError("stop before effect")
        ):
            with self.assertRaisesRegex(RuntimeError, "stop before effect"):
                self.owner._commit(self.permit, self.host, {"amount": 7})

        self.assertEqual(self.rows(), [])
        self.assertEqual(self.work_rows()[0][-1], "UNKNOWN")
        self.assertEqual(self.tokens(), [(self.permit.token_id, "consumed")])

        reopened = Owner.open(self.config)
        self.assertEqual(
            reopened.recover(self.host, self.permit), Recovery("UNKNOWN")
        )
        self.assertFalse(reopened.revoke(self.permit))
        retry = await self.guarded(owner=reopened)
        self.assertEqual(retry.result, {"committed": False})
        with self.assertRaises(Conflict):
            reopened.issue(self.other(self.host.work_id))
        self.assertEqual(self.rows(), [])

    async def test_native_receiver_readback_mismatch_rolls_back(self):
        await self.check_receiver_failure(
            "CREATE TRIGGER receiver_fault AFTER INSERT ON ledger "
            "BEGIN UPDATE ledger SET amount = 8 "
            "WHERE rowid = NEW.rowid; END",
            "receiver readback mismatch",
        )

    async def test_consumption_before_failed_marker_is_unknown(self):
        # Abort only the owner marker update, after the independent CFA CAS.
        path = self.root / "durable-owner.sqlite"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(
                "CREATE TRIGGER fail_marker BEFORE UPDATE OF state ON work "
                "WHEN NEW.state = 'UNKNOWN' BEGIN "
                "SELECT RAISE(ABORT, 'injected marker failure'); END"
            )

        with self.assertRaisesRegex(sqlite3.IntegrityError, "marker failure"):
            self.owner._commit(self.permit, self.host, {"amount": 7})

        with closing(sqlite3.connect(path)) as db, db:
            db.execute("DROP TRIGGER fail_marker")

        self.assertEqual(self.work_rows()[0][-1], "ISSUED")
        self.assertEqual(self.tokens(), [(self.permit.token_id, "consumed")])
        self.assertEqual(self.rows(), [])

        reopened = Owner.open(self.config)
        self.assertEqual(
            reopened.recover(self.host, self.permit), Recovery("UNKNOWN")
        )
        result = await self.guarded(owner=reopened)
        self.assertEqual(result.result, {"committed": False})
        with self.assertRaises(Conflict):
            reopened.issue(self.other(self.host.work_id))
        self.assertEqual(self.rows(), [])

    async def test_reservation_survives_failed_token_construction(self):
        approval = self.other("interrupted-reservation")
        with patch.object(
            durable, "build_token", side_effect=RuntimeError("issuance stopped")
        ):
            with self.assertRaisesRegex(RuntimeError, "issuance stopped"):
                self.owner.issue(approval)

        self.assertEqual(self.work_rows()[-1][-2:], (None, "RESERVED"))
        self.assertEqual(self.tokens(), [(self.permit.token_id, "issued")])

        reopened = Owner.open(self.config)
        self.assertEqual(reopened.recover(approval), Recovery("UNKNOWN"))
        with self.assertRaises(Conflict):
            reopened.issue(approval)
        with self.assertRaises(Conflict):
            reopened.issue(self.other(approval.work_id))
        self.assertEqual(self.rows(), [])

    async def test_cfa_issuance_before_publication_failure_stays_closed(self):
        approval = self.other("unpublished-work")
        original = self.owner._store.set_issued
        captured = []

        def stop_after_issuance(token):
            original(token)
            captured.append(token)
            raise RuntimeError("publication stopped")

        with patch.object(
            self.owner._store, "set_issued", side_effect=stop_after_issuance
        ):
            with self.assertRaisesRegex(RuntimeError, "publication stopped"):
                self.owner.issue(approval)

        self.assertEqual(len(captured), 1)
        self.assertEqual(self.work_rows()[-1][-2:], (None, "RESERVED"))
        self.assertEqual(self.tokens()[-1], (captured[0].token_id, "issued"))

        reopened = Owner.open(self.config)
        unpublished = Permit(approval, serialize_token(captured[0]))
        result = await self.guarded(
            owner=reopened, host=approval, permit=unpublished
        )
        self.assertEqual(result.result, {"committed": False})
        self.assertEqual(reopened.recover(approval), Recovery("UNKNOWN"))
        with self.assertRaises(Conflict):
            reopened.issue(approval)
        self.assertEqual(self.rows(), [])

    async def test_later_revocation_cannot_cancel_reserved_effect(self):
        peer = Owner.open(self.config)
        original = self.owner._append
        observations = []

        def after_admission(receipt):
            observations.append(peer.revoke(self.permit))
            observations.append(peer.advance_epoch())
            observations.append(peer.recover(self.host, self.permit))
            original(receipt)

        with patch.object(self.owner, "_append", side_effect=after_admission):
            result = await self.guarded()

        self.assertEqual(result.result, {"committed": True})
        self.assertEqual(observations, [False, 1, Recovery("UNKNOWN")])
        self.assertEqual(self.rows(), [self.expected()])
        self.assertEqual(
            peer.recover(self.host, self.permit),
            Recovery("COMMITTED", Receipt(*self.expected())),
        )

    async def test_missing_issued_record_cannot_authorize(self):
        path = self.root / "durable-authority.sqlite"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(
                "DELETE FROM token_status WHERE token_id = ?",
                (self.permit.token_id,),
            )

        reopened = Owner.open(self.config)
        result = await self.guarded(owner=reopened)
        self.assertEqual(result.result, {"committed": False})
        self.assertEqual(self.tokens(), [])
        self.assertEqual(self.rows(), [])
        self.assertEqual(
            reopened.recover(self.host, self.permit), Recovery("UNKNOWN")
        )

    async def test_pending_is_never_consumed_by_adapter(self):
        path = self.root / "durable-authority.sqlite"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(
                "UPDATE token_status SET status = 'pending' WHERE token_id = ?",
                (self.permit.token_id,),
            )

        reopened = Owner.open(self.config)
        result = await self.guarded(owner=reopened)
        self.assertEqual(result.result, {"committed": False})
        self.assertFalse(reopened._store.mark_consumed(self.permit.token_id))
        self.assertEqual(self.tokens(), [(self.permit.token_id, "pending")])
        self.assertEqual(self.rows(), [])

    async def test_receiver_primary_key_is_stable_work_identity(self):
        await self.guarded()
        original = Receipt(*self.expected())
        changed = replace(
            original, token_id=uuid.uuid4().hex, call_id=uuid.uuid4().hex
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.owner._append(changed)
        self.assertEqual(self.rows(), [self.expected()])

    async def test_receipt_mismatch_is_conflict_without_repair(self):
        await self.guarded()
        path = self.root / "durable-receiver.sqlite"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(
                "UPDATE ledger SET amount = 8 WHERE namespace = ? "
                "AND work_id = ?",
                (self.config.namespace, self.host.work_id),
            )
        before = self.rows()
        with self.assertRaises(Conflict):
            Owner.open(self.config).recover(self.host, self.permit)
        self.assertEqual(self.rows(), before)
        self.assertEqual(self.rows()[0][-1], 8)

    async def test_wrong_namespace_generation_or_key_denied(self):
        for config in (
            replace(self.config, namespace="other-owner"),
            replace(self.config, generation=uuid.uuid4().hex),
            replace(self.config, secret=secrets.token_hex(32)),
        ):
            with self.subTest(namespace=config.namespace):
                with self.assertRaisesRegex(ValueError, "identity mismatch"):
                    Owner.open(config)
        self.assertEqual(self.rows(), [])
        self.assertEqual(len(self.work_rows()), 1)

    async def test_existing_provision_refused_and_secret_not_stored(self):
        with self.assertRaises(FileExistsError):
            Owner.create(self.config)
        self.assertNotIn(self.config.secret, repr(self.config))
        for filename in Owner._FILES.values():
            with self.subTest(filename=filename):
                self.assertNotIn(
                    self.config.secret.encode("utf-8"),
                    (self.root / filename).read_bytes(),
                )
        self.assertEqual(self.tokens(), [(self.permit.token_id, "issued")])

    async def test_missing_files_never_recreated_on_open(self):
        for filename in Owner._FILES.values():
            path = self.root / filename
            saved = self.root / (filename + ".saved")
            with self.subTest(filename=filename):
                path.rename(saved)
                try:
                    with self.assertRaises(FileNotFoundError):
                        Owner.open(self.config)
                    self.assertFalse(path.exists())
                finally:
                    saved.rename(path)

        self.assertEqual(Owner.open(self.config).epoch, 0)

    async def test_missing_authority_after_open_never_recreated(self):
        path = self.root / "durable-authority.sqlite"
        saved = self.root / "authority.saved"
        path.rename(saved)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                self.owner._commit(self.permit, self.host, {"amount": 7})
            self.assertFalse(path.exists())
            self.assertEqual(self.rows(), [])
        finally:
            saved.rename(path)

    async def test_missing_schema_never_initialized_on_recovery(self):
        for filename, table in (
            ("durable-authority.sqlite", "token_status"),
            ("durable-receiver.sqlite", "ledger"),
            ("durable-owner.sqlite", "work"),
        ):
            with self.subTest(filename=filename):
                with tempfile.TemporaryDirectory() as directory:
                    config = replace(
                        self.config,
                        directory=Path(directory),
                        generation=uuid.uuid4().hex,
                    )
                    Owner.create(config)
                    path = config.directory / filename
                    with closing(sqlite3.connect(path)) as db, db:
                        db.execute("DROP TABLE " + table)

                    with self.assertRaises(sqlite3.OperationalError):
                        Owner.open(config)

                    with closing(sqlite3.connect(
                        path.as_uri() + "?mode=ro", uri=True
                    )) as db:
                        self.assertIsNone(
                            db.execute(
                                "SELECT name FROM sqlite_master "
                                "WHERE type = 'table' AND name = ?",
                                (table,),
                            ).fetchone()
                        )

    async def test_foreign_authority_and_receiver_files_denied(self):
        with tempfile.TemporaryDirectory() as directory:
            foreign = replace(
                self.config,
                directory=Path(directory),
                generation=uuid.uuid4().hex,
            )
            Owner.create(foreign)
            for filename in (
                "durable-authority.sqlite",
                "durable-receiver.sqlite",
            ):
                with self.subTest(filename=filename):
                    path = self.root / filename
                    saved = self.root / (filename + ".saved")
                    other = foreign.directory / filename
                    path.rename(saved)
                    try:
                        other.rename(path)
                        try:
                            with self.assertRaisesRegex(
                                ValueError, "identity mismatch"
                            ):
                                Owner.open(self.config)
                        finally:
                            path.rename(other)
                    finally:
                        saved.rename(path)

        self.assertEqual(Owner.open(self.config).epoch, 0)


if __name__ == "__main__":
    unittest.main()
