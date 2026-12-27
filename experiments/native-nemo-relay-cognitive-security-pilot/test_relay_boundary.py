import asyncio
from contextlib import closing, contextmanager, ExitStack
from dataclasses import replace
import datetime
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

import nemo_relay

import authority
from authority import (
    SQLiteUsedTokenStore,
    deserialize_token,
    serialize_token,
    validate_token,
)
from relay_boundary import (
    Binding,
    KEY_ID,
    Owner,
    TOOL,
    _digest,
    exact_amount,
    initial_guard,
)


@contextmanager
def advanced_authority_clock():
    """Advance only the authority module's clock for an expiry control."""
    offset = datetime.timedelta(days=3650)
    real_datetime = datetime.datetime
    real_time = time.time

    class FutureDateTime(real_datetime):
        @classmethod
        def now(cls, tz=None):
            return real_datetime.now(tz) + offset

        @classmethod
        def utcnow(cls):
            return real_datetime.utcnow() + offset

    def future_time():
        return real_time() + offset.total_seconds()

    class TimeModule:
        time = staticmethod(future_time)

        def __getattr__(self, name):
            return getattr(time, name)

    class DateTimeModule:
        datetime = FutureDateTime

        def __getattr__(self, name):
            return getattr(datetime, name)

    # Support module imports and directly imported clock functions/classes.
    # Never patch the process-wide clock or asyncio's monotonic clock.
    with ExitStack() as stack:
        for name, value in tuple(vars(authority).items()):
            if value is time:
                replacement = TimeModule()
            elif value is real_time:
                replacement = future_time
            elif value is datetime:
                replacement = DateTimeModule()
            elif value is real_datetime:
                replacement = FutureDateTime
            else:
                continue
            stack.enter_context(patch.object(authority, name, replacement))
        yield


class RelayBoundaryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.owner = Owner(self.root)
        self.host = Binding(
            subject="fixture-subject",
            call_id=uuid.uuid4().hex,
            epoch=self.owner.epoch,
            amount=7,
        )
        self.permit = self.owner.issue(self.host)
        self.guard_seen = []
        self.rewrites = 0
        self.next_calls = 0
        self.baseline_calls = 0
        self.receipts = []

        check = initial_guard(self.host)

        def guard(tool_name, args):
            if tool_name == TOOL:
                self.guard_seen.append(dict(args))
            return check(tool_name, args)

        name = "guard_" + uuid.uuid4().hex
        nemo_relay.guardrails.register_tool_conditional_execution(
            name, 10, guard
        )
        self.addCleanup(
            nemo_relay.guardrails.deregister_tool_conditional_execution,
            name,
        )

    def rows(self):
        path = (self.root / "ledger.sqlite").as_uri() + "?mode=ro"
        with closing(sqlite3.connect(path, uri=True)) as db:
            return db.execute(
                "SELECT operation_id, call_id, amount "
                "FROM ledger ORDER BY rowid"
            ).fetchall()

    def status(self):
        # Reopen the authority file independently of the owner's store.
        store = SQLiteUsedTokenStore(str(self.root / "authority.sqlite"))
        return store.get_status(self.permit.token_id)

    def expected_row(self):
        return (self.permit.token_id, self.host.call_id, 7)

    def authority_accepts(self, store):
        # Trusted fixture access only. No signing material enters Relay args.
        token = deserialize_token(self.permit.signed_token)
        return validate_token(
            token,
            self.owner._secret,
            self.host.subject,
            TOOL,
            store,
            expected_key_id=KEY_ID,
            expected_payload_hash=_digest(self.host, self.host.amount),
            expected_intent=self.host.scope,
            expected_policy_ids=[self.host.policy],
        )

    def rewrite(self, replacement):
        def change(tool_name, args):
            if tool_name != TOOL:
                return args
            self.rewrites += 1
            return dict(replacement)

        name = "rewrite_" + uuid.uuid4().hex
        nemo_relay.intercepts.register_tool_request(name, 10, False, change)
        self.addCleanup(nemo_relay.intercepts.deregister_tool_request, name)

    def middleware(
        self, *, repeat=False, concurrent=False, before=None,
        lose_response=False,
    ):
        async def intercept(context, next_call):
            if before is not None:
                before()

            async def invoke(args):
                self.next_calls += 1
                result = await next_call(args)
                self.receipts.append(dict(result.result))
                return result

            if concurrent:
                # Two native continuations with independent argument objects.
                first, second = await asyncio.gather(
                    invoke(dict(context.args)),
                    invoke(dict(context.args)),
                )
                result = second
            else:
                result = await invoke(context.args)
                if repeat:
                    result = await invoke(context.args)

            if lose_response:
                # Simulate erasure of the response after receiver completion.
                return nemo_relay.ToolExecutionInterceptOutcome(
                    {"acknowledgement": "unavailable"},
                    annotation=result.annotation,
                )
            return nemo_relay.ToolExecutionInterceptOutcome(
                result.result, annotation=result.annotation
            )

        name = "execution_" + uuid.uuid4().hex
        nemo_relay.intercepts.register_tool_execution(name, 10, intercept)
        self.addCleanup(nemo_relay.intercepts.deregister_tool_execution, name)

    async def baseline(self, args):
        # Deliberately missing final authorization. Test-only fixed receiver.
        async def effect(actual_args):
            self.baseline_calls += 1
            amount = exact_amount(actual_args)
            if amount is None:
                return nemo_relay.ToolExecutionResult({"committed": False})
            self.owner._append(uuid.uuid4().hex, self.host.call_id, amount)
            return nemo_relay.ToolExecutionResult({"committed": True})

        return await nemo_relay.tools.execute(
            TOOL,
            args,
            effect,
            tool_call_id=self.host.call_id,
            execution_context={},
        )

    async def guarded(self, *, host=None, permit=None, args=None):
        return await self.owner.execute(
            self.permit if permit is None else permit,
            self.host if host is None else host,
            {"amount": 7} if args is None else args,
        )

    async def test_baseline_later_rewrite_commits_unapproved_amount(self):
        self.rewrite({"amount": 8})
        await self.baseline({"amount": 7})
        self.assertEqual(self.guard_seen, [{"amount": 7}])
        self.assertEqual(self.rewrites, 1)
        self.assertEqual(self.baseline_calls, 1)
        rows = self.rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][1:], (self.host.call_id, 8))

    async def test_guarded_later_rewrite_has_no_effect(self):
        self.rewrite({"amount": 8})
        await self.guarded()
        self.assertEqual(self.guard_seen, [{"amount": 7}])
        self.assertEqual(self.rewrites, 1)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

    async def test_guarded_exact_commit(self):
        await self.guarded()
        self.assertEqual(self.guard_seen, [{"amount": 7}])
        self.assertEqual(self.rows(), [self.expected_row()])
        self.assertEqual(self.status(), "consumed")

    async def test_baseline_repeated_next_call_commits_twice(self):
        self.middleware(repeat=True)
        await self.baseline({"amount": 7})
        self.assertEqual(self.guard_seen, [{"amount": 7}])
        self.assertEqual(self.next_calls, 2)
        self.assertEqual(self.baseline_calls, 2)
        rows = self.rows()
        self.assertEqual(
            [row[1:] for row in rows],
            [(self.host.call_id, 7), (self.host.call_id, 7)],
        )
        self.assertNotEqual(rows[0][0], rows[1][0])

    async def test_guarded_repeated_next_call_commits_once(self):
        self.middleware(repeat=True)
        await self.guarded()
        self.assertEqual(self.guard_seen, [{"amount": 7}])
        self.assertEqual(self.next_calls, 2)
        self.assertEqual(self.rows(), [self.expected_row()])
        self.assertEqual(self.status(), "consumed")

    async def test_baseline_concurrent_next_call_commits_twice(self):
        self.middleware(concurrent=True)
        await self.baseline({"amount": 7})
        self.assertEqual(self.guard_seen, [{"amount": 7}])
        self.assertEqual(self.next_calls, 2)
        self.assertEqual(self.baseline_calls, 2)
        self.assertEqual(
            self.receipts,
            [{"committed": True}, {"committed": True}],
        )
        rows = self.rows()
        self.assertEqual(
            [row[1:] for row in rows],
            [(self.host.call_id, 7), (self.host.call_id, 7)],
        )
        self.assertNotEqual(rows[0][0], rows[1][0])

    async def test_guarded_concurrent_next_call_commits_once(self):
        self.middleware(concurrent=True)
        await self.guarded()
        self.assertEqual(self.guard_seen, [{"amount": 7}])
        self.assertEqual(self.next_calls, 2)
        self.assertEqual(len(self.receipts), 2)
        self.assertCountEqual(
            self.receipts,
            [{"committed": True}, {"committed": False}],
        )
        self.assertEqual(self.rows(), [self.expected_row()])
        self.assertEqual(self.status(), "consumed")

    async def test_initial_rejection_prevents_later_rewrite(self):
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
        self.assertEqual(self.status(), "issued")

    async def test_revoked_after_guard_before_commit(self):
        def revoke():
            self.assertTrue(self.owner.revoke(self.permit))

        self.middleware(before=revoke)
        await self.guarded()
        self.assertEqual(self.guard_seen, [{"amount": 7}])
        self.assertEqual(self.next_calls, 1)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "revoked")

    async def test_epoch_advanced_after_guard_before_commit(self):
        self.middleware(before=self.owner.advance_epoch)
        await self.guarded()
        self.assertEqual(self.guard_seen, [{"amount": 7}])
        self.assertEqual(self.next_calls, 1)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

    async def test_expired_signed_permit_has_no_effect(self):
        # Genuine owner-issued token. Its signed bytes remain unchanged.
        snapshot = self.permit.signed_token
        self.assertTrue(self.authority_accepts(self.owner._store))
        self.assertEqual(self.status(), "issued")

        with advanced_authority_clock():
            self.assertFalse(self.authority_accepts(self.owner._store))
            result = await self.guarded()

        self.assertEqual(result.result, {"committed": False})
        self.assertEqual(self.guard_seen, [{"amount": 7}])
        self.assertEqual(self.permit.signed_token, snapshot)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")
        self.assertTrue(self.authority_accepts(self.owner._store))

    async def test_signed_permit_without_issued_record_has_no_effect(self):
        # Present the original signed token to an empty lifecycle store.
        # The owner secret, binding, epoch and signed bytes remain unchanged.
        path = self.root / "empty-authority.sqlite"
        empty = SQLiteUsedTokenStore(str(path))
        self.assertIsNone(empty.get_status(self.permit.token_id))
        self.assertTrue(self.authority_accepts(empty))

        with patch.object(self.owner, "_store", empty):
            result = await self.guarded()

        self.assertEqual(result.result, {"committed": False})
        self.assertEqual(self.guard_seen, [{"amount": 7}])
        self.assertEqual(self.rows(), [])
        reopened = SQLiteUsedTokenStore(str(path))
        self.assertIsNone(reopened.get_status(self.permit.token_id))
        self.assertEqual(self.status(), "issued")

    async def test_duplicate_call_id_cannot_receive_second_grant(self):
        with self.assertRaisesRegex(ValueError, r"^call ID already reserved$"):
            self.owner.issue(self.host)

        with self.assertRaisesRegex(ValueError, r"^call ID already reserved$"):
            self.owner.issue(replace(self.host, amount=8))

        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

        await self.guarded()
        self.assertEqual(self.rows(), [self.expected_row()])
        self.assertEqual(self.status(), "consumed")

        with self.assertRaisesRegex(ValueError, r"^call ID already reserved$"):
            self.owner.issue(self.host)

        epoch = self.owner.advance_epoch()
        with self.assertRaisesRegex(ValueError, r"^call ID already reserved$"):
            self.owner.issue(replace(self.host, epoch=epoch))

        self.assertEqual(self.rows(), [self.expected_row()])
        self.assertEqual(self.status(), "consumed")

    async def test_distinct_call_ids_allow_distinct_grants(self):
        other = replace(self.host, call_id=uuid.uuid4().hex)
        other_permit = self.owner.issue(other)
        self.assertNotEqual(other_permit.token_id, self.permit.token_id)

        await self.guarded()
        await self.guarded(host=other, permit=other_permit)

        self.assertEqual(
            self.rows(),
            [
                self.expected_row(),
                (other_permit.token_id, other.call_id, 7),
            ],
        )
        self.assertEqual(self.status(), "consumed")
        store = SQLiteUsedTokenStore(str(self.root / "authority.sqlite"))
        self.assertEqual(store.get_status(other_permit.token_id), "consumed")

    async def test_wrong_host_subject(self):
        await self.guarded(host=replace(self.host, subject="another-subject"))
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

    async def test_wrong_host_call(self):
        await self.guarded(host=replace(self.host, call_id="another-call"))
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

    async def test_wrong_host_epoch(self):
        await self.guarded(host=replace(self.host, epoch=1))
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

    async def test_wrong_host_approved_args(self):
        await self.guarded(host=replace(self.host, amount=8))
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

    async def test_wrong_host_scope(self):
        await self.guarded(host=replace(self.host, scope="another-scope"))
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

    async def test_wrong_host_policy(self):
        await self.guarded(host=replace(self.host, policy="another-policy"))
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

    async def test_wrong_host_tool(self):
        await self.guarded(host=replace(self.host, tool="another-tool"))
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

    async def test_signed_payload_binds_call_even_if_binding_replaced(self):
        changed = replace(self.host, call_id="different-call")
        altered = replace(self.permit, binding=changed)
        await self.guarded(host=changed, permit=altered)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

    async def test_invalid_signature(self):
        token = deserialize_token(self.permit.signed_token)
        altered = replace(
            self.permit,
            signed_token=serialize_token(replace(token, signature="0" * 64)),
        )
        await self.guarded(permit=altered)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

    async def test_malformed_serialized_permit_has_no_effect(self):
        for malformed in ("", "{", "{}", "null", "[]"):
            with self.subTest(serialized=malformed):
                altered = replace(self.permit, signed_token=malformed)
                result = await self.guarded(permit=altered)
                self.assertEqual(result.result, {"committed": False})
                self.assertEqual(self.rows(), [])
                self.assertEqual(self.status(), "issued")

    async def test_forged_token_id_has_no_effect(self):
        token = deserialize_token(self.permit.signed_token)
        forged_id = uuid.uuid4().hex
        self.assertNotEqual(forged_id, token.token_id)
        forged = replace(token, token_id=forged_id)
        altered = replace(self.permit, signed_token=serialize_token(forged))

        result = await self.guarded(permit=altered)
        self.assertEqual(result.result, {"committed": False})
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")
        store = SQLiteUsedTokenStore(str(self.root / "authority.sqlite"))
        self.assertIsNone(store.get_status(forged_id))

    async def test_final_float_is_not_exact_integer(self):
        self.rewrite({"amount": 7.0})
        await self.guarded()
        self.assertEqual(self.rewrites, 1)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

    async def test_final_extra_field_is_rejected(self):
        self.rewrite({"amount": 7, "subject": self.host.subject})
        await self.guarded()
        self.assertEqual(self.rewrites, 1)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

    async def test_final_boolean_is_rejected(self):
        self.rewrite({"amount": True})
        await self.guarded()
        self.assertEqual(self.rewrites, 1)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

    async def test_final_missing_amount_is_rejected(self):
        self.rewrite({})
        await self.guarded()
        self.assertEqual(self.rewrites, 1)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

    async def test_final_string_amount_is_rejected(self):
        self.rewrite({"amount": "7"})
        await self.guarded()
        self.assertEqual(self.rewrites, 1)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

    async def test_final_out_of_range_amount_is_rejected(self):
        self.rewrite({"amount": 101})
        await self.guarded()
        self.assertEqual(self.rewrites, 1)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

    async def test_final_forged_authority_fields_are_rejected(self):
        self.rewrite({
            "amount": 7,
            "call_id": self.host.call_id,
            "token_id": self.permit.token_id,
            "approved": True,
        })
        await self.guarded()
        self.assertEqual(self.rewrites, 1)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.status(), "issued")

    async def test_exact_durable_consumed_replay(self):
        await self.guarded()
        self.assertEqual(self.rows(), [self.expected_row()])
        self.assertEqual(self.status(), "consumed")

        # Fresh closure and native execution, same signed authority.
        await self.guarded()
        self.assertEqual(self.guard_seen, [{"amount": 7}, {"amount": 7}])
        self.assertEqual(self.rows(), [self.expected_row()])
        self.assertEqual(self.status(), "consumed")

    async def test_postcommit_acknowledgement_loss_passive_read(self):
        self.middleware(lose_response=True)
        result = await self.guarded()
        self.assertEqual(result.result, {"acknowledgement": "unavailable"})
        self.assertEqual(self.next_calls, 1)

        # Passive receiver lookup by the previously known operation ID.
        path = (self.root / "ledger.sqlite").as_uri() + "?mode=ro"
        with closing(sqlite3.connect(path, uri=True)) as db:
            receipt = db.execute(
                "SELECT operation_id, call_id, amount "
                "FROM ledger WHERE operation_id = ?",
                (self.permit.token_id,),
            ).fetchone()

        self.assertEqual(receipt, self.expected_row())
        self.assertEqual(self.rows(), [self.expected_row()])
        self.assertEqual(self.status(), "consumed")
        self.assertEqual(self.next_calls, 1)


if __name__ == "__main__":
    unittest.main()
