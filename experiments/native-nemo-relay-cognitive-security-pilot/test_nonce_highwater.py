"""Synthetic, process-local nonce high-water regression tests."""

from contextlib import closing, contextmanager
from pathlib import Path
import secrets
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import durable_boundary as durable
from durable_boundary import Approval, Config, Conflict
from relay_boundary import Binding
import risk_boundary as risk
import sealed_boundary as sealed


class SecondEncryptionBlocked(AssertionError):
    """The fixture never delegates a second encryption to its original key."""


class NonceSpy:
    def __init__(self, cipher):
        self._delegate = cipher
        self.nonces = []

    def encrypt(self, nonce, raw, aad):
        self.nonces.append(bytes(nonce))
        if len(self.nonces) != 1:
            raise SecondEncryptionBlocked(
                "second encryption intercepted before AES delegation"
            )
        return self._delegate.encrypt(nonce, raw, aad)

    def decrypt(self, nonce, ciphertext, aad):
        return self._delegate.decrypt(nonce, ciphertext, aad)


class ReservationFault(RuntimeError):
    pass


class NonceHighwaterTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.config = Config(
            self.root,
            "nonce-fixture",
            uuid.uuid4().hex,
            secrets.token_hex(32),
            mode=durable.Mode.SEALED,
        )
        self.owner = sealed.SealedOwner.create(
            self.config, attempt_limit=3
        )
        self.a = self.approval("work-a", 0, 7)
        self.b = self.approval("work-b", 0, 8)
        self.c = self.approval("work-c", 0, 9)

    @staticmethod
    def approval(work, epoch, amount):
        # Deliberately independent of the owner's epoch property.
        return Approval(
            work,
            Binding("fixture-subject", uuid.uuid4().hex, epoch, amount),
        )

    def path(self, role):
        return self.root / ("durable-" + role + ".sqlite")

    def read(self, role, sql, parameters=()):
        with closing(sqlite3.connect(
            self.path(role).as_uri() + "?mode=ro", uri=True
        )) as db:
            return db.execute(sql, parameters).fetchall()

    def write_owner(self, sql, parameters=()):
        with closing(sqlite3.connect(self.path("owner"))) as db, db:
            return db.execute(sql, parameters).rowcount

    def counters(self):
        return self.read(
            "owner",
            "SELECT epoch, attempts FROM sealed_counter ORDER BY epoch",
        )

    def tokens(self):
        return self.read(
            "authority",
            "SELECT token_id, status FROM token_status ORDER BY rowid",
        )

    def rows(self):
        return self.read(
            "receiver",
            "SELECT work_id, token_id, amount FROM ledger ORDER BY rowid",
        )

    def backup(self, source, destination):
        # Both connections are fresh, idle and closed before returning.
        with closing(sqlite3.connect(
            source.as_uri() + "?mode=ro", uri=True
        )) as src, closing(sqlite3.connect(destination)) as dst:
            self.assertFalse(src.in_transaction)
            self.assertFalse(dst.in_transaction)
            src.backup(dst)
            self.assertFalse(src.in_transaction)
            self.assertFalse(dst.in_transaction)

    def snapshot(self):
        snapshot = self.root / "owner-snapshot.sqlite"
        self.backup(self.path("owner"), snapshot)
        return snapshot

    def restore(self, snapshot):
        self.backup(snapshot, self.path("owner"))

    def spy(self):
        spy = NonceSpy(self.owner._cipher)
        self.owner._cipher = spy
        return spy

    async def execute(self, grant, host):
        result = await self.owner.execute(
            grant, host, {"ref": grant.ref}
        )
        return dict(result.result)

    def assert_closed(self, grant=None):
        self.assertIsNone(self.owner._cipher)
        self.assertEqual(self.owner._grants, {})
        before = (self.counters(), self.tokens(), self.rows())

        for _ in range(2):
            with self.assertRaises(RuntimeError):
                self.owner.issue(self.c, "synthetic retry")
            with self.assertRaises(RuntimeError):
                self.owner.rotate()
            with self.assertRaises(RuntimeError):
                self.owner.revoke(grant, self.a)
            with self.assertRaises(RuntimeError):
                _ = self.owner.epoch

        self.assertEqual(
            (self.counters(), self.tokens(), self.rows()), before
        )

    async def test_owner_snapshot_restore_same_live_cipher(self):
        self.assertEqual(self.counters(), [(0, 0)])
        self.assertEqual(self.tokens(), [])
        self.assertEqual(self.rows(), [])
        snapshot = self.snapshot()
        spy = self.spy()

        grant = self.owner.issue(self.a, "synthetic A")
        first = (1).to_bytes(12, "big")
        self.assertEqual(spy.nonces, [first])
        self.assertEqual(self.counters(), [(0, 1)])
        self.assertEqual(
            await self.execute(grant, self.a), {"committed": True}
        )
        expected_tokens = [(grant._permit.token_id, "consumed")]
        expected_rows = [("work-a", grant._permit.token_id, 7)]
        self.assertEqual(self.tokens(), expected_tokens)
        self.assertEqual(self.rows(), expected_rows)

        self.restore(snapshot)
        self.assertIs(self.owner._cipher, spy)
        self.assertEqual(self.counters(), [(0, 0)])
        self.assertEqual(self.tokens(), expected_tokens)
        self.assertEqual(self.rows(), expected_rows)

        # No epoch accessor or other wrapper operation before B.
        try:
            self.owner.issue(self.b, "distinct synthetic B")
        except SecondEncryptionBlocked:
            self.assertEqual(
                spy.nonces, [first, first],
                "unexpected second nonce at the encryption boundary",
            )
            self.fail(
                "BASELINE REGRESSION: same live cipher received nonce 1 "
                "twice; second AES invocation was prevented by the spy"
            )
        except Conflict:
            pass
        else:
            self.fail("restored counter did not reject issuance")

        self.assertEqual(spy.nonces, [first])
        self.assertEqual(self.owner._highwater, 1)
        self.assertEqual(self.counters(), [(0, 0)])
        self.assertEqual(self.tokens(), expected_tokens)
        self.assertEqual(self.rows(), expected_rows)
        self.assert_closed(grant)
        self.assertEqual(
            await self.execute(grant, self.a), {"committed": False}
        )
        self.assertEqual(self.tokens(), expected_tokens)
        self.assertEqual(self.rows(), expected_rows)
        self.assertEqual(spy.nonces, [first])

        # Passive recovery need not reconcile independently restored stores.
        try:
            self.owner.recover(self.a)
        except Conflict:
            pass
        self.assert_closed(grant)

    async def test_forward_counter_mismatch_before_issue(self):
        spy = self.spy()
        grant = self.owner.issue(self.a, "synthetic A")
        tokens = self.tokens()
        self.assertEqual(self.write_owner(
            "UPDATE sealed_counter SET attempts=2 WHERE epoch=0"
        ), 1)

        with self.assertRaises(Conflict):
            self.owner.issue(self.b, "synthetic B")

        self.assertEqual(spy.nonces, [(1).to_bytes(12, "big")])
        self.assertEqual(self.owner._highwater, 1)
        self.assertEqual(self.counters(), [(0, 2)])
        self.assertEqual(self.tokens(), tokens)
        self.assertEqual(self.rows(), [])
        self.assert_closed(grant)

        # Repairing the row cannot revive a poisoned host.
        self.write_owner("UPDATE sealed_counter SET attempts=1")
        self.assert_closed(grant)
        self.assertEqual(
            await self.execute(grant, self.a), {"committed": False}
        )
        self.assertEqual(self.tokens(), tokens)
        self.assertEqual(self.rows(), [])

    async def test_final_admission_detects_counter_rollback(self):
        grant = self.owner.issue(self.a, "synthetic A")
        snapshot = self.snapshot()
        self.owner.issue(self.b, "synthetic B")
        tokens = self.tokens()
        self.restore(snapshot)

        # A remains an intact, issued grant in the restored owner database.
        self.assertEqual(self.counters(), [(0, 1)])
        self.assertEqual(
            self.read("owner", "SELECT work_id, state FROM work"),
            [("work-a", "ISSUED")],
        )
        self.assertEqual(
            await self.execute(grant, self.a), {"committed": False}
        )
        self.assertEqual(self.tokens(), tokens)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.owner._highwater, 2)
        self.assert_closed(grant)

    async def test_revoke_checks_counter_before_authority_change(self):
        grant = self.owner.issue(self.a, "synthetic A")
        tokens = self.tokens()
        self.write_owner("UPDATE sealed_counter SET attempts=0")
        with self.assertRaises(Conflict):
            self.owner.revoke(grant, self.a)
        self.assertEqual(self.tokens(), tokens)
        self.assertEqual(self.rows(), [])
        self.assert_closed(grant)

    async def test_rotation_checks_counter_before_advance(self):
        grant = self.owner.issue(self.a, "synthetic A")
        self.write_owner("UPDATE sealed_counter SET attempts=0")
        with patch.object(
            self.owner._owner, "advance_epoch",
            side_effect=AssertionError("unexpected epoch advance"),
        ) as advance:
            with self.assertRaises(Conflict):
                self.owner.rotate()
            advance.assert_not_called()

        self.assertEqual(
            self.read("owner", "SELECT epoch FROM owner_epoch"), [(0,)]
        )
        self.assertEqual(self.counters(), [(0, 0)])
        self.assertEqual(self.owner._highwater, 1)
        self.assert_closed(grant)

    async def test_missing_counter_preserves_conflict_and_poison(self):
        spy = self.spy()
        self.write_owner("DELETE FROM sealed_counter")
        with self.assertRaises(Conflict):
            self.owner.issue(self.a, "synthetic A")
        self.assertEqual(spy.nonces, [])
        self.assertEqual(self.tokens(), [])
        self.assertEqual(self.rows(), [])
        self.assert_closed()

    async def test_counter_update_abort_burns_memory_and_poison(self):
        spy = self.spy()
        self.write_owner(
            "CREATE TRIGGER reject_reservation "
            "BEFORE UPDATE OF attempts ON sealed_counter "
            "BEGIN SELECT RAISE(ABORT, 'reservation stopped'); END"
        )
        with self.assertRaisesRegex(
            sqlite3.IntegrityError, "reservation stopped"
        ):
            self.owner.issue(self.a, "synthetic A")

        self.assertEqual(self.owner._highwater, 1)
        self.assertEqual(self.counters(), [(0, 0)])
        self.assertEqual(spy.nonces, [])
        self.assertEqual(self.tokens(), [])
        self.assertEqual(self.rows(), [])
        self.write_owner("DROP TRIGGER reject_reservation")
        self.assert_closed()

    async def test_counter_update_ignored_is_terminal(self):
        spy = self.spy()
        self.write_owner(
            "CREATE TRIGGER ignore_reservation "
            "BEFORE UPDATE OF attempts ON sealed_counter "
            "BEGIN SELECT RAISE(IGNORE); END"
        )
        with self.assertRaises(Conflict):
            self.owner.issue(self.a, "synthetic A")
        self.assertEqual(self.owner._highwater, 1)
        self.assertEqual(self.counters(), [(0, 0)])
        self.assertEqual(spy.nonces, [])
        self.assertEqual(self.tokens(), [])
        self.assert_closed()

    def reservation_fault(self, after_commit):
        original = self.owner._owner._locked
        observations = []

        @contextmanager
        def faulty_writer():
            with original() as db:
                yield db
                observations.append((
                    self.owner._highwater,
                    db.execute(
                        "SELECT attempts FROM sealed_counter WHERE epoch=0"
                    ).fetchone(),
                ))
                if not after_commit:
                    raise ReservationFault("before commit")
            raise ReservationFault("after commit")

        return faulty_writer, observations

    def check_commit_fault(self, after_commit):
        spy = self.spy()
        writer, observations = self.reservation_fault(after_commit)
        message = "after commit" if after_commit else "before commit"

        with patch.object(self.owner._owner, "_locked", writer):
            with self.assertRaisesRegex(ReservationFault, message):
                self.owner.issue(self.a, "synthetic A")

        self.assertEqual(observations, [(1, (1,))])
        self.assertEqual(self.owner._highwater, 1)
        self.assertEqual(self.counters(), [(0, int(after_commit))])
        self.assertEqual(spy.nonces, [])
        self.assertEqual(self.tokens(), [])
        self.assertEqual(self.rows(), [])
        self.assert_closed()
        self.assertEqual(spy.nonces, [])

    async def test_reservation_failure_before_commit(self):
        self.check_commit_fault(False)

    async def test_reservation_failure_after_commit(self):
        self.check_commit_fault(True)

    async def test_postcommit_issue_failure_preserves_burn(self):
        spy = self.spy()
        with patch.object(
            durable, "build_token",
            side_effect=RuntimeError("synthetic issuance failure"),
        ):
            with self.assertRaisesRegex(
                RuntimeError, "synthetic issuance failure"
            ):
                self.owner.issue(self.a, "synthetic A")

        self.assertEqual(self.owner._highwater, 1)
        self.assertEqual(self.counters(), [(0, 1)])
        self.assertEqual(spy.nonces, [])
        self.assertIs(self.owner._cipher, spy)

        grant = self.owner.issue(self.b, "synthetic B")
        self.assertEqual(spy.nonces, [(2).to_bytes(12, "big")])
        self.assertEqual(self.owner._highwater, 2)
        self.assertEqual(self.counters(), [(0, 2)])
        self.assertEqual(
            await self.execute(grant, self.b), {"committed": True}
        )

    async def test_cap_preserves_key_and_manual_rotation(self):
        original = self.owner._cipher
        grant = self.owner.issue(self.a, "synthetic A")
        self.owner.issue(self.b, "synthetic B")
        self.owner.issue(self.c, "synthetic C")
        extra = self.approval("work-extra", 0, 10)
        tokens = self.tokens()

        for _ in range(2):
            with self.assertRaises(OverflowError):
                self.owner.issue(extra, "synthetic overflow")
            self.assertIs(self.owner._cipher, original)
            self.assertEqual(self.owner._highwater, 3)
            self.assertEqual(self.counters(), [(0, 3)])
            self.assertEqual(self.tokens(), tokens)

        self.assertEqual(
            await self.execute(grant, self.a), {"committed": True}
        )
        self.assertEqual(self.owner.rotate(), 1)
        self.assertIsNotNone(self.owner._cipher)
        self.assertIsNot(self.owner._cipher, original)
        self.assertEqual(self.owner._highwater, 0)
        self.assertEqual(self.counters(), [(0, 3), (1, 0)])

        fresh = self.approval("work-fresh", 1, 11)
        new_grant = self.owner.issue(fresh, "synthetic fresh key")
        self.assertEqual(self.owner._highwater, 1)
        self.assertEqual(self.counters(), [(0, 3), (1, 1)])
        self.assertEqual(
            self.read(
                "owner",
                "SELECT nonce FROM sealed_envelope WHERE ref=?",
                (new_grant.ref,),
            ),
            [((1).to_bytes(12, "big"),)],
        )
        self.assertEqual(
            await self.execute(new_grant, fresh), {"committed": True}
        )
        self.assertEqual(len(self.rows()), 2)

    async def test_rotation_failure_never_resets_highwater(self):
        grant = self.owner.issue(self.a, "synthetic A")
        with patch.object(sealed, "AESGCM", autospec=True) as factory:
            factory.generate_key.side_effect = RuntimeError(
                "synthetic key generation failure"
            )
            with self.assertRaisesRegex(
                RuntimeError, "synthetic key generation failure"
            ):
                self.owner.rotate()

        self.assertEqual(self.owner._highwater, 1)
        self.assertEqual(self.counters(), [(0, 1), (1, 0)])
        self.assert_closed(grant)

    async def test_rotation_rejects_nonzero_new_counter(self):
        grant = self.owner.issue(self.a, "synthetic A")
        self.write_owner(
            "CREATE TRIGGER alter_new_counter "
            "AFTER INSERT ON sealed_counter WHEN NEW.epoch=1 "
            "BEGIN UPDATE sealed_counter SET attempts=1 "
            "WHERE epoch=NEW.epoch; END"
        )
        with self.assertRaises(Conflict):
            self.owner.rotate()
        self.assertEqual(self.owner._highwater, 1)
        self.assert_closed(grant)

    async def test_risk_owner_inherits_reservation_check(self):
        directory = self.root / "risk-fixture"
        directory.mkdir()
        self.root = directory
        config = Config(
            directory,
            "nonce-risk-fixture",
            uuid.uuid4().hex,
            secrets.token_hex(32),
            mode=durable.Mode.RISK,
        )
        signer = Ed25519PrivateKey.generate()
        public_key = signer.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        now = 1_000_000
        self.owner = risk.RiskOwner.create(
            config, public_key=public_key, clock=lambda: now,
            attempt_limit=3,
        )
        observation = risk.Observation(
            risk.DOMAIN,
            risk.VERSION,
            config.namespace,
            config.generation,
            risk.COMPONENT,
            risk.sealed.RECIPIENT,
            risk.RESOURCE,
            risk.POLICY_DIGEST,
            1,
            now,
            secrets.token_hex(32),
            10,
        )
        signature = signer.sign(risk.canonical_observation(observation))
        self.assertEqual(self.owner.observe(observation, signature), "LOW")

        # Preserve exactly the accepted LOW state in the snapshot.
        snapshot = self.snapshot()
        spy = self.spy()
        grant = self.owner.issue(self.a, "synthetic risk A")
        tokens = self.tokens()
        self.assertEqual(self.counters(), [(0, 1)])
        self.restore(snapshot)
        self.assertEqual(self.counters(), [(0, 0)])

        with self.assertRaises(Conflict):
            self.owner.issue(self.b, "synthetic risk B")

        self.assertEqual(spy.nonces, [(1).to_bytes(12, "big")])
        self.assertEqual(self.owner._highwater, 1)
        self.assertEqual(self.tokens(), tokens)
        self.assertEqual(self.rows(), [])
        self.assert_closed(grant)
        self.assertEqual(
            await self.execute(grant, self.a), {"committed": False}
        )
        self.assertEqual(self.tokens(), tokens)
        self.assertEqual(self.rows(), [])


if __name__ == "__main__":
    unittest.main()
