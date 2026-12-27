"""Real child processes and native sealed Relay admission regressions."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch
import uuid

import durable_boundary as durable
from relay_boundary import Binding
import sealed_boundary as sealed
import work_anchor as anchor
from anchored_boundary import AnchoredOwner


def read(path, sql, parameters=()):
    with closing(sqlite3.connect(
        path.as_uri() + "?mode=ro", uri=True
    )) as db:
        return db.execute(sql, parameters).fetchall()


def backup(source, destination):
    with closing(sqlite3.connect(
        source.as_uri() + "?mode=ro", uri=True
    )) as src, closing(sqlite3.connect(destination)) as dst:
        src.backup(dst)


class Fixture:
    def setup_fixture(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve(strict=True)
        self.local = self.root / "local"
        self.retained = self.root / "retained"
        self.local.mkdir()
        self.retained.mkdir()
        self.namespace = "synthetic-owner"
        self.generation = uuid.uuid4().hex
        self.config = anchor.provision(
            self.retained,
            namespace=self.namespace,
            generation=self.generation,
            anchor_id=uuid.uuid4().hex,
            audience=anchor.AUDIENCE,
        )
        self.database = self.retained / anchor.DATABASE

    def tombstones(self):
        return read(
            self.database,
            "SELECT revision, namespace, work_id, generation, "
            "binding_digest, epoch, token_id, call_id, recipient, "
            "request_id, request_digest FROM tombstone ORDER BY revision",
        )

    def fields(self, work="work-a"):
        return {
            "work_id": work,
            "epoch": 0,
            "binding_digest": sha256(b"synthetic-binding").hexdigest(),
            "token_id": uuid.uuid4().hex,
            "call_id": uuid.uuid4().hex,
            "recipient": anchor.RECIPIENT,
        }


class WorkAnchorTests(Fixture, unittest.TestCase):
    def setUp(self):
        self.setup_fixture()

    def child(self, raw):
        # Test-only malformed input driver. The executable, script and
        # working directory are the same pinned fixture locations.
        return subprocess.run(
            [
                str(anchor.EXECUTABLE), "-I", "-S", "-B",
                str(anchor.SCRIPT),
            ],
            cwd=str(self.retained),
            input=raw,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=anchor.TIMEOUT,
            shell=False,
            close_fds=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )

    def test_provision_exclusive_reopen_and_restart(self):
        self.assertTrue(anchor.EXECUTABLE.is_absolute())
        self.assertTrue(anchor.SCRIPT.is_absolute())
        self.assertEqual(anchor.SCRIPT.name, "work_anchor.py")
        self.assertEqual(self.tombstones(), [])
        anchor.verify(self.config)
        with self.assertRaises(FileExistsError):
            anchor.provision(
                self.retained,
                namespace=self.namespace,
                generation=self.generation,
                anchor_id=self.config.anchor_id,
            )

        fields = self.fields()
        request, raw = anchor._request(self.config, **fields)
        reply = anchor._exchange(self.config, raw)
        self.assertTrue(anchor._response(
            self.config, request, raw, reply
        ))
        first = self.tombstones()
        self.assertEqual(first, [(
            1, self.namespace, fields["work_id"], self.generation,
            fields["binding_digest"], 0, fields["token_id"],
            fields["call_id"], anchor.RECIPIENT,
            request["request_id"], sha256(raw).hexdigest(),
        )])

        # A fresh process must deny even the identical signed packet.
        replay = anchor._exchange(self.config, raw)
        self.assertFalse(anchor._response(
            self.config, request, raw, replay
        ))
        self.assertFalse(anchor.claim(self.config, **fields))
        self.assertFalse(anchor.claim(self.config, **{
            **self.fields(),
            "binding_digest": sha256(b"another binding").hexdigest(),
            "epoch": 1,
        }))
        self.assertEqual(self.tombstones(), first)

        self.assertTrue(anchor.claim(
            self.config, **self.fields("work-b")
        ))
        self.assertEqual(
            [(row[0], row[2]) for row in self.tombstones()],
            [(1, "work-a"), (2, "work-b")],
        )

    def test_two_competing_real_processes(self):
        barrier = threading.Barrier(2)
        claims = [self.fields(), self.fields()]
        claims[1]["epoch"] = 7
        claims[1]["binding_digest"] = sha256(b"competing").hexdigest()

        def compete(fields):
            barrier.wait(timeout=5)
            return anchor.claim(self.config, **fields)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(compete, claims))

        self.assertCountEqual(results, [True, False])
        rows = self.tombstones()
        self.assertEqual(len(rows), 1)
        winner = claims[results.index(True)]
        self.assertEqual(rows[0][4:8], (
            winner["binding_digest"], winner["epoch"],
            winner["token_id"], winner["call_id"],
        ))

    def test_wrong_pins_and_wrong_secret(self):
        fields = self.fields()
        for changes in (
            {"namespace": "another-owner"},
            {"generation": uuid.uuid4().hex},
            {"anchor_id": uuid.uuid4().hex},
            {"audience": "another-authority"},
            {"secret": secrets.token_bytes(32)},
        ):
            with self.subTest(field=next(iter(changes))):
                wrong = replace(self.config, **changes)
                with self.assertRaises(anchor.AnchorError):
                    anchor.verify(wrong)
                with self.assertRaises(anchor.AnchorError):
                    anchor.claim(wrong, **fields)
                self.assertEqual(self.tombstones(), [])

    def test_strict_paths_and_missing_store(self):
        for path in (
            Path("retained"),
            self.retained / ".." / "retained",
            self.root / ("x" * 1025),
            self.root / "absent",
        ):
            with self.assertRaises(anchor.AnchorError):
                anchor.verify(replace(self.config, directory=path))

        missing = self.root / "missing"
        missing.mkdir()
        config = replace(self.config, directory=missing)
        with self.assertRaises(anchor.AnchorError):
            anchor.claim(config, **self.fields())
        self.assertEqual(list(missing.iterdir()), [])

        moved = self.retained / "saved.sqlite"
        self.database.rename(moved)
        with self.assertRaises(anchor.AnchorError):
            anchor.verify(self.config)
        with self.assertRaises(anchor.AnchorError):
            anchor.claim(self.config, **self.fields())
        self.assertFalse(self.database.exists())

    def test_strict_client_fields(self):
        fields = self.fields()
        invalid = (
            ("work_id", ""),
            ("work_id", "x" * 129),
            ("work_id", "a\x00b"),
            ("epoch", True),
            ("epoch", -1),
            ("epoch", 1 << 63),
            ("epoch", 0.0),
            ("binding_digest", "A" * 64),
            ("binding_digest", "0" * 63),
            ("token_id", False),
            ("call_id", []),
            ("recipient", "other"),
        )
        for name, value in invalid:
            with self.subTest(field=name):
                with self.assertRaises(anchor.AnchorError):
                    anchor.claim(self.config, **{**fields, name: value})
        self.assertEqual(self.tombstones(), [])

    def test_real_child_rejects_malformed_and_forged_requests(self):
        body, raw = anchor._request(self.config, **self.fields())
        packet = anchor._decode(raw)
        bad_mac = "0" if packet["mac"][0] != "0" else "1"
        forged = anchor._canonical({
            **packet, "mac": bad_mac + packet["mac"][1:],
        })
        missing = dict(body)
        del missing["work_id"]

        invalid = [
            b"",
            b"{",
            b" " + raw,
            raw + b"\n",
            b"{" + b'"body":{},' + raw[1:],
            b"x" * (anchor.LIMIT + 1),
            forged,
            anchor._canonical({**packet, "extra": 1}),
        ]
        for changed in (
            missing,
            {**body, "op": "delete"},
            {**body, "version": True},
            {**body, "epoch": False},
            {**body, "recipient": "different"},
            {**body, "namespace": "different"},
            {**body, "audience": "different"},
            {**body, "generation": "different"},
            {**body, "anchor_id": "different"},
            {**body, "request_id": "bad"},
            {**body, "work_id": "a" * 129},
            {**body, "extra": 0},
        ):
            invalid.append(anchor._signed(
                self.config.secret, b"request", changed
            ))

        for index, message in enumerate(invalid):
            with self.subTest(case=index):
                result = self.child(message)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")
                self.assertEqual(self.tombstones(), [])

    def test_response_authentication_and_request_correlation(self):
        body, raw = anchor._request(self.config, **self.fields())
        reply = anchor._exchange(self.config, raw)
        self.assertTrue(anchor._response(
            self.config, body, raw, reply
        ))
        packet = anchor._decode(reply)
        original = packet["body"]
        other_body, other_raw = anchor._request(
            self.config, **self.fields("work-b")
        )

        with self.assertRaises(anchor.AnchorError):
            anchor._response(self.config, other_body, other_raw, reply)

        forged_body = {**original, "verdict": "DENY"}
        invalid = [
            b"",
            b"{",
            reply + b"\n",
            b"{" + b'"body":{},' + reply[1:],
            b"x" * (anchor.LIMIT + 1),
            anchor._canonical({**packet, "body": forged_body}),
            anchor._signed(self.config.secret, b"request", original),
            anchor._signed(secrets.token_bytes(32), b"response", original),
        ]
        for changes in (
            {"request_id": other_body["request_id"]},
            {"request_digest": sha256(other_raw).hexdigest()},
            {"verdict": "allow"},
            {"verdict": True},
            {"revision": True},
            {"revision": 0},
            {"version": True},
            {"anchor_id": "different"},
            {"namespace": "different"},
            {"generation": "different"},
            {"audience": "different"},
            {"extra": 1},
        ):
            invalid.append(anchor._signed(
                self.config.secret, b"response", {**original, **changes}
            ))

        for index, message in enumerate(invalid):
            with self.subTest(case=index):
                with self.assertRaises(anchor.AnchorError):
                    anchor._response(self.config, body, raw, message)
        self.assertEqual(len(self.tombstones()), 1)

    def test_missing_metadata_is_not_repaired(self):
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("DROP TABLE anchor_identity")
        with self.assertRaises(anchor.AnchorError):
            anchor.verify(self.config)
        with self.assertRaises(anchor.AnchorError):
            anchor.claim(self.config, **self.fields())
        self.assertEqual(self.tombstones(), [])
        self.assertEqual(read(
            self.database,
            "SELECT name FROM sqlite_master WHERE name='anchor_identity'",
        ), [])


class NativeAnchorTests(Fixture, unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.setup_fixture()
        self.owner_config = durable.Config(
            self.local,
            self.namespace,
            self.generation,
            secrets.token_hex(32),
            mode=durable.Mode.ANCHORED_SEALED,
            anchor_config=self.config,
        )
        self.owner = AnchoredOwner.create(
            self.owner_config,
            anchor_config=self.config,
            attempt_limit=4,
        )
        self.a = self.approval("work-a", 0, 7)
        self.b = self.approval("work-b", 0, 8)

    @staticmethod
    def approval(work, epoch, amount):
        return durable.Approval(
            work,
            Binding("fixture-subject", uuid.uuid4().hex, epoch, amount),
        )

    def path(self, role):
        return self.local / ("durable-" + role + ".sqlite")

    def states(self):
        return read(
            self.path("owner"),
            "SELECT work_id,state FROM work ORDER BY rowid",
        )

    def tokens(self):
        return read(
            self.path("authority"),
            "SELECT token_id,status FROM token_status ORDER BY rowid",
        )

    def ledger(self):
        return read(
            self.path("receiver"),
            "SELECT work_id,token_id,amount FROM ledger ORDER BY rowid",
        )

    def counters(self):
        return read(
            self.path("owner"),
            "SELECT epoch,attempts FROM sealed_counter ORDER BY epoch",
        )

    def snapshot(self, roles):
        snapshots = {}
        for role in roles:
            destination = self.root / ("snapshot-" + role + ".sqlite")
            backup(self.path(role), destination)
            snapshots[role] = destination
        return snapshots

    def restore(self, snapshots):
        for role, source in snapshots.items():
            backup(source, self.path(role))

    async def execute(self, grant, host, ref=None):
        result = await self.owner.execute(
            grant, host, {"ref": grant.ref if ref is None else ref}
        )
        return dict(result.result)

    def assert_closed(self, grant):
        self.assertIsNone(self.owner._cipher)
        self.assertEqual(self.owner._grants, {})
        with self.assertRaises(RuntimeError):
            self.owner.issue(self.b, "synthetic B")
        with self.assertRaises(RuntimeError):
            self.owner.rotate()
        with self.assertRaises(RuntimeError):
            self.owner.revoke(grant, self.a)
        with self.assertRaises(RuntimeError):
            _ = self.owner.epoch

    def assert_consumed_unknown(self, grant):
        self.assertEqual(self.states(), [("work-a", "UNKNOWN")])
        self.assertEqual(
            self.tokens(), [(grant._permit.token_id, "consumed")]
        )

    def assert_exact_tombstone(self, grant, host):
        rows = self.tombstones()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][:9], (
            1,
            self.namespace,
            host.work_id,
            self.generation,
            durable._digest(
                self.owner_config, host, host.binding.amount
            ),
            host.binding.epoch,
            grant._permit.token_id,
            host.binding.call_id,
            sealed.RECIPIENT,
        ))
        self.assertTrue(anchor._hex(rows[0][9]))
        self.assertTrue(anchor._hex(rows[0][10]))

    def test_native_sdk_and_inherited_execution(self):
        self.assertEqual(version("nemo-relay"), "1.0.1")
        self.assertIs(AnchoredOwner.execute, sealed.SealedOwner.execute)
        self.assertIs(AnchoredOwner._verify, sealed.SealedOwner._verify)
        self.assertIs(self.owner._owner._sealed_host, self.owner)
        self.assertIs(self.owner._MODE, durable.Mode.ANCHORED_SEALED)

    def test_reject_mismatched_or_overlapping_configuration(self):
        other = self.root / "other-local"
        other.mkdir()
        config = replace(self.owner_config, directory=other)

        for changes in (
            {"namespace": "different"},
            {"generation": uuid.uuid4().hex},
            {"mode": durable.Mode.PLAIN},
            {"mode": durable.Mode.RISK},
        ):
            with self.assertRaises(ValueError):
                AnchoredOwner.create(
                    replace(config, **changes),
                    anchor_config=self.config,
                )
            self.assertEqual(list(other.iterdir()), [])

        with self.assertRaises(anchor.AnchorError):
            AnchoredOwner.create(
                config,
                anchor_config=replace(
                    self.config, secret=secrets.token_bytes(32)
                ),
            )
        self.assertEqual(list(other.iterdir()), [])

        for path in (self.retained, self.root):
            with self.assertRaises(ValueError):
                AnchoredOwner.create(
                    replace(config, directory=path),
                    anchor_config=self.config,
                )

    async def test_local_owner_authority_rollback(self):
        grant = self.owner.issue(self.a, "synthetic A")
        snapshots = self.snapshot(("owner", "authority"))
        self.assertEqual(self.counters(), [(0, 1)])
        self.assertEqual(self.owner._highwater, 1)
        self.assertEqual(self.states(), [("work-a", "ISSUED")])
        self.assertEqual(self.tombstones(), [])

        original = self.owner._owner._insert_receipt
        observed = []

        def observe(receipt):
            observed.append(receipt.work_id)
            return original(receipt)

        with patch.object(self.owner._owner, "_insert_receipt", observe):
            self.assertEqual(
                await self.execute(grant, self.a), {"committed": True}
            )
            expected = [("work-a", grant._permit.token_id, 7)]
            self.assertEqual(observed, ["work-a"])
            self.assertEqual(self.ledger(), expected)
            self.assert_consumed_unknown(grant)
            self.assert_exact_tombstone(grant, self.a)
            retained = self.tombstones()

            self.restore(snapshots)
            self.assertEqual(self.owner._highwater, 1)
            self.assertEqual(self.counters(), [(0, 1)])
            self.assertEqual(self.states(), [("work-a", "ISSUED")])
            self.assertEqual(
                self.tokens(), [(grant._permit.token_id, "issued")]
            )
            self.assertEqual(self.ledger(), expected)
            self.assertEqual(self.tombstones(), retained)

            self.assertEqual(
                await self.execute(grant, self.a), {"committed": False}
            )
            self.assert_consumed_unknown(grant)
            self.assertEqual(observed, ["work-a"])
            self.assertEqual(self.ledger(), expected)
            self.assertEqual(self.tombstones(), retained)
            self.assertEqual(self.owner.recover(self.a).state, "COMMITTED")

            fresh = self.owner.issue(self.b, "synthetic B")
            self.assertEqual(self.counters(), [(0, 2)])
            self.assertEqual(
                await self.execute(fresh, self.b), {"committed": True}
            )
            self.assertEqual(observed, ["work-a", "work-b"])
            self.assertEqual(
                self.ledger(),
                expected + [("work-b", fresh._permit.token_id, 8)],
            )
            self.assertEqual(
                [(row[0], row[2]) for row in self.tombstones()],
                [(1, "work-a"), (2, "work-b")],
            )

    async def test_receiver_rollback_does_not_reinvoke(self):
        grant = self.owner.issue(self.a, "synthetic A")
        snapshots = self.snapshot(("owner", "authority", "receiver"))
        original = self.owner._owner._insert_receipt
        calls = []
        completed = []

        def observe(receipt):
            calls.append(receipt.work_id)
            result = original(receipt)
            completed.append(receipt.work_id)
            return result

        with patch.object(self.owner._owner, "_insert_receipt", observe):
            self.assertEqual(
                await self.execute(grant, self.a), {"committed": True}
            )
            self.assertEqual(completed, ["work-a"])
            self.assertEqual(len(self.ledger()), 1)
            retained = self.tombstones()

            self.restore(snapshots)
            self.assertEqual(self.ledger(), [])
            self.assertEqual(self.counters(), [(0, 1)])
            self.assertEqual(
                await self.execute(grant, self.a), {"committed": False}
            )
            self.assert_consumed_unknown(grant)
            self.assertEqual(calls, ["work-a"])
            self.assertEqual(completed, ["work-a"])
            self.assertEqual(self.ledger(), [])
            self.assertEqual(self.tombstones(), retained)
            self.assertEqual(self.owner.recover(self.a).state, "UNKNOWN")

    async def test_lost_real_child_response_after_commit(self):
        grant = self.owner.issue(self.a, "synthetic A")
        exchange = anchor._exchange
        completed = []
        original_append = self.owner._owner._insert_receipt
        calls = []

        def observe(receipt):
            calls.append(receipt.work_id)
            return original_append(receipt)

        def erase(config, raw):
            # Observe committed local state before launching the real child.
            before = (self.states(), self.tokens(), self.ledger())
            reply = exchange(config, raw)
            request = anchor._authenticated(
                config.secret, b"request", raw
            )
            allowed = anchor._response(config, request, raw, reply)
            completed.append((before, allowed, len(self.tombstones())))
            return b""

        with patch.object(self.owner._owner, "_insert_receipt", observe):
            with patch.object(anchor, "_exchange", erase):
                self.assertEqual(
                    await self.execute(grant, self.a),
                    {"committed": False},
                )
                self.assertEqual(
                    await self.execute(grant, self.a),
                    {"committed": False},
                )

            self.assertEqual(completed, [(
                (
                    [("work-a", "UNKNOWN")],
                    [(grant._permit.token_id, "consumed")],
                    [],
                ),
                True,
                1,
            )])
            self.assertEqual(calls, [])
            self.assertEqual(self.ledger(), [])
            self.assert_consumed_unknown(grant)
            self.assert_exact_tombstone(grant, self.a)
            self.assert_closed(grant)
            self.assertEqual(self.owner.recover(self.a).state, "UNKNOWN")

        # Independent fixture probe, outside the closed owner. This does
        # not resend the lost packet or invoke the native receiver.
        retained = self.tombstones()
        self.assertFalse(anchor.claim(self.config, **self.fields()))
        self.assertEqual(self.tombstones(), retained)
        self.assertEqual(self.ledger(), [])

    async def test_missing_anchor_after_issue_freezes_host(self):
        grant = self.owner.issue(self.a, "synthetic A")
        saved = self.retained / "offline.sqlite"
        self.database.rename(saved)
        with patch.object(
            self.owner._owner,
            "_insert_receipt",
            wraps=self.owner._owner._insert_receipt,
        ) as append:
            self.assertEqual(
                await self.execute(grant, self.a), {"committed": False}
            )
            append.assert_not_called()

        self.assertFalse(self.database.exists())
        self.assertEqual(self.ledger(), [])
        self.assert_consumed_unknown(grant)
        self.assert_closed(grant)
        self.assertEqual(read(
            saved, "SELECT count(*) FROM tombstone"
        ), [(0,)])

    async def test_mutated_ref_denies_before_claim(self):
        grant = self.owner.issue(self.a, "synthetic A")
        changed = ("0" if grant.ref[0] != "0" else "1") + grant.ref[1:]
        self.assertEqual(
            await self.execute(grant, self.a, changed),
            {"committed": False},
        )
        self.assertEqual(self.tombstones(), [])
        self.assertEqual(self.states(), [("work-a", "ISSUED")])
        self.assertEqual(
            self.tokens(), [(grant._permit.token_id, "issued")]
        )
        self.assertEqual(self.ledger(), [])
        self.assertEqual(
            await self.execute(grant, self.a), {"committed": True}
        )
        self.assert_exact_tombstone(grant, self.a)

    async def test_forward_counter_denies_before_claim(self):
        grant = self.owner.issue(self.a, "synthetic A")
        with closing(sqlite3.connect(self.path("owner"))) as db, db:
            changed = db.execute(
                "UPDATE sealed_counter SET attempts=2 WHERE epoch=0"
            )
            self.assertEqual(changed.rowcount, 1)

        self.assertEqual(
            await self.execute(grant, self.a), {"committed": False}
        )
        self.assertEqual(self.owner._highwater, 1)
        self.assertEqual(self.counters(), [(0, 2)])
        self.assertEqual(self.tombstones(), [])
        self.assertEqual(self.states(), [("work-a", "ISSUED")])
        self.assertEqual(
            self.tokens(), [(grant._permit.token_id, "issued")]
        )
        self.assertEqual(self.ledger(), [])
        self.assert_closed(grant)

    async def test_fresh_positive_and_manual_epoch(self):
        grant = self.owner.issue(self.a, "synthetic A")
        self.assertEqual(
            await self.execute(grant, self.a), {"committed": True}
        )
        self.assertEqual(
            await self.execute(grant, self.a), {"committed": False}
        )
        self.assertEqual(self.owner.rotate(), 1)
        later = self.approval("work-later", 1, 9)
        fresh = self.owner.issue(later, "synthetic later")
        self.assertEqual(
            await self.execute(fresh, later), {"committed": True}
        )
        self.assertEqual(self.counters(), [(0, 1), (1, 1)])
        self.assertEqual(
            [(row[0], row[2], row[5]) for row in self.tombstones()],
            [(1, "work-a", 0), (2, "work-later", 1)],
        )
        self.assertEqual(len(self.ledger()), 2)


if __name__ == "__main__":
    unittest.main()

