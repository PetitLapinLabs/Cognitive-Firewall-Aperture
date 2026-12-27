"""Mandatory protected mode regressions using the native Relay entry point."""

from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import json
import secrets
import sqlite3
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import durable_boundary as durable
import risk_boundary as risk
import sealed_boundary as sealed
import test_work_anchor as baseline
import work_anchor as anchor
from anchored_boundary import AnchoredOwner


MODE = durable.Mode.ANCHORED_SEALED


class MandatoryAnchorTests(baseline.Fixture, unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.setup_fixture()
        self.cfg = durable.Config(
            self.local, self.namespace, self.generation,
            secrets.token_hex(32), mode=MODE, anchor_config=self.config,
        )
        self.a = baseline.NativeAnchorTests.approval("work-a", 0, 7)
        self.b = baseline.NativeAnchorTests.approval("work-b", 0, 8)

    def create(self):
        return AnchoredOwner.create(self.cfg, anchor_config=self.config)

    def path(self, role):
        return self.local / durable.Owner._FILES[role]

    def rows(self, role, sql):
        return baseline.read(self.path(role), sql)

    def ledger(self):
        return self.rows(
            "receiver", "SELECT work_id,token_id,amount FROM ledger ORDER BY rowid"
        )

    def change(self, path, sql):
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(sql)

    def snapshot(self):
        saved = {}
        for role in durable.Owner._FILES:
            saved[role] = self.root / (role + ".backup")
            baseline.backup(self.path(role), saved[role])
        return saved

    def restore(self, saved):
        for role, source in saved.items():
            baseline.backup(source, self.path(role))

    async def native(self, owner, grant, host):
        result = await owner.execute(grant, host, {"ref": grant.ref})
        return dict(result.result)["committed"]

    def assert_spent(self, grant):
        self.assertEqual(
            self.rows("owner", "SELECT work_id,state FROM work"),
            [("work-a", "UNKNOWN")],
        )
        self.assertEqual(
            self.rows("authority", "SELECT token_id,status FROM token_status"),
            [(grant._permit.token_id, "consumed")],
        )

    def assert_poisoned(self, owner):
        self.assertIsNone(owner._cipher)
        self.assertEqual(owner._grants, {})
        with self.assertRaises(RuntimeError):
            owner.issue(self.b, "synthetic")
        with self.assertRaises(RuntimeError):
            owner.rotate()

    def test_wrong_creators_and_invalid_pins_allocate_nothing(self):
        public = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        for create in (
            durable.Owner.create,
            sealed.SealedOwner.create,
            lambda cfg: risk.RiskOwner.create(cfg, public_key=public),
        ):
            with self.subTest(create=create):
                with self.assertRaises(ValueError):
                    create(self.cfg)
                self.assertEqual(list(self.local.iterdir()), [])

        for mode in (durable.Mode.PLAIN, durable.Mode.SEALED, durable.Mode.RISK):
            wrong = replace(self.cfg, mode=mode)
            with self.subTest(mode=mode):
                with self.assertRaises(ValueError):
                    AnchoredOwner.create(wrong, anchor_config=self.config)
                with self.assertRaises(ValueError):
                    durable.Owner.open(wrong)
                self.assertEqual(list(self.local.iterdir()), [])

        for pin in (
            None,
            {},
            replace(self.config, secret=bytearray(self.config.secret)),
            replace(self.config, secret=secrets.token_bytes(32)),
            replace(self.config, namespace="different"),
            replace(self.config, generation="different"),
            replace(self.config, anchor_id="different"),
            replace(self.config, audience="different"),
            replace(self.config, directory=self.local),
        ):
            with self.subTest(pin_type=type(pin)):
                with self.assertRaises((ValueError, anchor.AnchorError)):
                    AnchoredOwner.create(
                        replace(self.cfg, anchor_config=pin),
                        anchor_config=self.config,
                    )
                self.assertEqual(list(self.local.iterdir()), [])

        for create, mode in (
            (durable.Owner.create, durable.Mode.PLAIN),
            (sealed.SealedOwner.create, durable.Mode.SEALED),
        ):
            with self.assertRaises(ValueError):
                create(replace(self.cfg, mode=mode))
            self.assertEqual(list(self.local.iterdir()), [])

    def test_missing_retained_store_before_allocation(self):
        self.database.rename(self.root / "offline.sqlite")
        with self.assertRaises(anchor.AnchorError):
            self.create()
        self.assertFalse(self.database.exists())
        self.assertEqual(list(self.local.iterdir()), [])

    def test_exact_pin_and_all_three_identity_fingerprints(self):
        owner = self.create()
        grant = owner.issue(self.a, "synthetic")
        rows = self.rows("owner", "SELECT singleton,pin FROM anchor_pin")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], 1)
        expected = {
            "domain": anchor.DOMAIN,
            "version": anchor.VERSION,
            "audience": anchor.AUDIENCE,
            "anchor_id": self.config.anchor_id,
            "namespace": self.namespace,
            "generation": self.generation,
            "recipient": sealed.RECIPIENT,
            "directory": str(self.retained),
            "secret_fingerprint": sha256(
                b"synthetic-durable-anchor-key-v1\x00" + self.config.secret
            ).hexdigest(),
        }
        self.assertEqual(json.loads(rows[0][1]), expected)
        self.assertEqual(
            rows[0][1],
            json.dumps(expected, sort_keys=True, separators=(",", ":")),
        )
        self.assertNotIn(self.config.secret.hex(), repr(self.cfg))

        for role in durable.Owner._FILES:
            original = durable._identity(self.cfg, role)
            self.assertEqual(
                self.rows(
                    role,
                    "SELECT namespace,generation,role,mode,fingerprint "
                    "FROM durable_identity",
                ),
                [original],
            )
            raw = self.path(role).read_bytes()
            self.assertNotIn(self.config.secret, raw)
            self.assertNotIn(self.config.secret.hex().encode(), raw)
            self.assertNotIn(self.cfg.secret.encode(), raw)

            for changes in (
                {"directory": self.root / "other"},
                {"anchor_id": "other"},
                {"namespace": "other"},
                {"generation": "other"},
                {"audience": "other"},
                {"secret": secrets.token_bytes(32)},
            ):
                changed = replace(
                    self.cfg, anchor_config=replace(self.config, **changes)
                )
                self.assertNotEqual(durable._identity(changed, role), original)
                self.assertNotEqual(
                    durable._digest(changed, self.a, 7),
                    durable._digest(self.cfg, self.a, 7),
                )
        self.assertEqual(
            durable.deserialize_token(grant._permit.signed_token).payload_hash,
            durable._digest(self.cfg, self.a, 7),
        )

    async def test_native_and_passive_reopen_no_plain_authority(self):
        owner = self.create()
        grant = owner.issue(self.a, "synthetic")
        reopened = durable.Owner.open(self.cfg)
        self.assertFalse(hasattr(reopened, "_sealed_host"))
        self.assertEqual(reopened.recover(self.a, grant._permit).state, "UNKNOWN")

        with self.assertRaises(durable.Conflict):
            reopened.issue(self.b)
        with self.assertRaises(durable.Conflict):
            reopened.advance_epoch()
        self.assertFalse(reopened.revoke(grant._permit))

        with patch.object(anchor, "claim", wraps=anchor.claim) as claim:
            for ordinary in (reopened, owner._owner):
                result = await durable.Owner.execute(
                    ordinary, grant._permit, self.a, {"amount": 7}
                )
                self.assertIs(result.result["committed"], False)
                self.assertIsNone(ordinary._admit(
                    grant._permit, self.a, {"amount": 7},
                    _check=lambda db: True,
                ))
            claim.assert_not_called()
            self.assertEqual(self.ledger(), [])
            self.assertEqual(
                self.rows("authority", "SELECT status FROM token_status"),
                [("issued",)],
            )
            self.assertIs(await self.native(owner, grant, self.a), True)
            claim.assert_called_once()

        self.assert_spent(grant)
        self.assertEqual(len(self.tombstones()), 1)
        receipt = reopened.recover(self.a, grant._permit).receipt
        self.assertEqual(receipt.token_id, grant._permit.token_id)
        self.assertIs(reopened._append(receipt), False)
        self.assertIs(owner._owner._append(receipt), False)
        self.assertEqual(self.ledger(), [("work-a", grant._permit.token_id, 7)])

    def test_ordinary_open_cannot_downgrade_or_upgrade(self):
        self.create()
        for mode in (durable.Mode.PLAIN, durable.Mode.SEALED, durable.Mode.RISK):
            with self.subTest(mode=mode):
                with self.assertRaises(ValueError):
                    durable.Owner.open(replace(
                        self.cfg, mode=mode, anchor_config=None
                    ))
        with self.assertRaises(ValueError):
            durable.Owner.open(replace(self.cfg, anchor_config=None))

        separate = self.root / "legacy"
        separate.mkdir()
        legacy = replace(
            self.cfg, directory=separate,
            mode=durable.Mode.SEALED, anchor_config=None,
        )
        sealed.SealedOwner.create(legacy)
        anchored = replace(self.cfg, directory=separate)
        with self.assertRaises(ValueError):
            durable.Owner.open(anchored)
        with self.assertRaises(FileExistsError):
            AnchoredOwner.create(anchored, anchor_config=self.config)
        self.assertEqual(
            baseline.read(
                separate / "durable-owner.sqlite",
                "SELECT name FROM sqlite_master WHERE name='anchor_pin'",
            ),
            [],
        )
        self.assertEqual(durable.Owner.open(legacy).epoch, 0)

    def test_valid_copied_credentials_wrong_directory_and_scope_denied(self):
        self.create()
        other = self.root / "other-retained"
        other.mkdir()
        baseline.backup(self.database, other / anchor.DATABASE)
        moved = replace(self.config, directory=other)
        anchor.verify(moved)
        with self.assertRaisesRegex(ValueError, "identity mismatch"):
            durable.Owner.open(replace(self.cfg, anchor_config=moved))

        for changes in (
            {"anchor_id": "wrong"},
            {"namespace": "wrong"},
            {"generation": "wrong"},
            {"audience": "wrong"},
            {"secret": secrets.token_bytes(32)},
        ):
            wrong = replace(self.config, **changes)
            with self.subTest(field=next(iter(changes))):
                with self.assertRaises((ValueError, anchor.AnchorError)):
                    durable.Owner.open(replace(self.cfg, anchor_config=wrong))

    async def test_fresh_replacement_secret_fails_open_and_admission(self):
        owner = self.create()
        grant = owner.issue(self.a, "synthetic")
        self.database.rename(self.root / "original.sqlite")
        replacement = anchor.provision(
            self.retained, namespace=self.namespace,
            generation=self.generation, anchor_id=self.config.anchor_id,
        )
        self.assertNotEqual(self.config.secret, replacement.secret)
        with self.assertRaises(anchor.AnchorError):
            durable.Owner.open(self.cfg)
        with self.assertRaisesRegex(ValueError, "identity mismatch"):
            durable.Owner.open(replace(self.cfg, anchor_config=replacement))

        with patch.object(
            owner._owner, "_insert_receipt",
            wraps=owner._owner._insert_receipt,
        ) as insert:
            self.assertIs(await self.native(owner, grant, self.a), False)
            insert.assert_not_called()
        self.assert_spent(grant)
        self.assert_poisoned(owner)
        self.assertEqual(self.tombstones(), [])
        self.assertEqual(self.ledger(), [])

    async def test_missing_retained_table_is_never_repaired(self):
        owner = self.create()
        grant = owner.issue(self.a, "synthetic")
        self.change(self.database, "DROP TABLE tombstone")
        with self.assertRaises(anchor.AnchorError):
            durable.Owner.open(self.cfg)
        self.assertIs(await self.native(owner, grant, self.a), False)
        self.assert_spent(grant)
        self.assert_poisoned(owner)
        self.assertEqual(self.ledger(), [])
        self.assertEqual(baseline.read(
            self.database,
            "SELECT name FROM sqlite_master WHERE name='tombstone'",
        ), [])

    async def test_missing_malformed_or_foreign_pin_denies_before_consumption(self):
        owner = self.create()
        grant = owner.issue(self.a, "synthetic")
        saved = self.snapshot()
        path = self.path("owner")
        for sql in (
            "DROP TABLE anchor_pin",
            "DELETE FROM anchor_pin",
            "UPDATE anchor_pin SET pin='{}'",
            "UPDATE anchor_pin SET pin=pin || ' '",
            "ALTER TABLE anchor_pin ADD COLUMN extra TEXT",
        ):
            with self.subTest(sql=sql):
                self.restore(saved)
                self.change(path, sql)
                with self.assertRaises(durable.Conflict):
                    durable.Owner.open(self.cfg)
                with patch.object(anchor, "claim", wraps=anchor.claim) as claim:
                    self.assertIs(await self.native(owner, grant, self.a), False)
                    claim.assert_not_called()
                self.assertEqual(
                    self.rows("authority", "SELECT status FROM token_status"),
                    [("issued",)],
                )
                self.assertEqual(self.ledger(), [])
                self.assertEqual(self.tombstones(), [])

        self.restore(saved)
        with closing(sqlite3.connect(path)) as db, db:
            pin = db.execute("SELECT pin FROM anchor_pin").fetchone()[0]
            db.execute("DROP TABLE anchor_pin")
            db.execute("CREATE TABLE anchor_pin(singleton INTEGER, pin TEXT)")
            db.execute("INSERT INTO anchor_pin VALUES(1,?)", (pin,))
        with self.assertRaises(durable.Conflict):
            durable.Owner.open(self.cfg)
        self.assertIs(await self.native(owner, grant, self.a), False)
        self.assertEqual(self.tombstones(), [])

    async def test_inherited_dispatch_rollback_duplicate_then_distinct(self):
        owner = self.create()
        grant = owner.issue(self.a, "synthetic")
        saved = self.snapshot()
        physical = owner._owner._insert_receipt
        observations = []

        def insert(receipt):
            observations.append((
                receipt.work_id,
                len(self.tombstones()),
                self.rows("authority", "SELECT status FROM token_status ORDER BY rowid"),
                self.rows("owner", "SELECT state FROM work ORDER BY rowid"),
            ))
            return physical(receipt)

        with patch.object(
            owner._owner, "_insert_receipt", side_effect=insert
        ) as writer, patch.object(anchor, "claim", wraps=anchor.claim) as claim:
            result = await sealed.SealedOwner.execute(
                owner, grant, self.a, {"ref": grant.ref}
            )
            self.assertIs(result.result["committed"], True)
            self.assertEqual(claim.call_count, 1)
            self.assertEqual(writer.call_count, 1)
            self.assertEqual(observations, [
                ("work-a", 1, [("consumed",)], [("UNKNOWN",)])
            ])
            retained = self.tombstones()
            self.restore(saved)
            self.assertEqual(self.ledger(), [])

            self.assertIs(sealed.SealedOwner._commit(
                owner, grant, self.a, {"ref": grant.ref}
            ), False)
            self.assertEqual(claim.call_count, 2)
            self.assertEqual(writer.call_count, 1)
            self.assertEqual(self.tombstones(), retained)
            self.assert_spent(grant)
            self.assertEqual(owner.recover(self.a).state, "UNKNOWN")
            self.assertIsNotNone(owner._cipher)

            self.assertIs(await self.native(owner, grant, self.a), False)
            self.assertEqual(claim.call_count, 2)
            fresh = owner.issue(self.b, "synthetic")
            self.assertIs(await self.native(owner, fresh, self.b), True)
            self.assertEqual(claim.call_count, 3)
            self.assertEqual(writer.call_count, 2)
            self.assertEqual(
                [row[0] for row in observations], ["work-a", "work-b"]
            )
            self.assertEqual(self.ledger(), [
                ("work-b", fresh._permit.token_id, 8)
            ])
            self.assertEqual(
                [row[2] for row in self.tombstones()], ["work-a", "work-b"]
            )

    async def test_preexisting_authenticated_deny_is_false_without_poison(self):
        self.assertTrue(anchor.claim(self.config, **self.fields()))
        owner = self.create()
        grant = owner.issue(self.a, "synthetic")
        with patch.object(
            owner._owner, "_insert_receipt", wraps=owner._owner._insert_receipt
        ) as insert:
            self.assertIs(await self.native(owner, grant, self.a), False)
            insert.assert_not_called()
            self.assert_spent(grant)
            self.assertIsNotNone(owner._cipher)
            fresh = owner.issue(self.b, "synthetic")
            self.assertIs(await self.native(owner, fresh, self.b), True)
            insert.assert_called_once()
        self.assertEqual(self.ledger(), [("work-b", fresh._permit.token_id, 8)])

    async def test_lost_authenticated_response_no_resend(self):
        owner = self.create()
        grant = owner.issue(self.a, "synthetic")
        exchange = anchor._exchange
        calls = []

        def lose(config, raw):
            self.assert_spent(grant)
            reply = exchange(config, raw)
            request = anchor._authenticated(config.secret, b"request", raw)
            calls.append(anchor._response(config, request, raw, reply))
            return b""

        with patch.object(anchor, "_exchange", side_effect=lose), patch.object(
            owner._owner, "_insert_receipt", wraps=owner._owner._insert_receipt
        ) as insert:
            self.assertIs(await self.native(owner, grant, self.a), False)
            self.assertIs(await self.native(owner, grant, self.a), False)
            insert.assert_not_called()
        self.assertEqual(calls, [True])
        self.assert_spent(grant)
        self.assert_poisoned(owner)
        self.assertEqual(len(self.tombstones()), 1)
        self.assertEqual(self.ledger(), [])
        self.assertEqual(durable.Owner.open(self.cfg).recover(self.a).state, "UNKNOWN")

    async def test_non_boolean_allow_cannot_reach_receiver(self):
        owner = self.create()
        grant = owner.issue(self.a, "synthetic")
        with patch.object(anchor, "claim", return_value=1) as claim, patch.object(
            owner._owner, "_insert_receipt", wraps=owner._owner._insert_receipt
        ) as insert:
            self.assertIs(await self.native(owner, grant, self.a), False)
            claim.assert_called_once()
            insert.assert_not_called()
        self.assert_spent(grant)
        self.assert_poisoned(owner)
        self.assertEqual(self.ledger(), [])

    async def test_receiver_fault_after_allow_is_terminal(self):
        owner = self.create()
        grant = owner.issue(self.a, "synthetic")
        self.change(
            self.path("receiver"),
            "CREATE TRIGGER ignore_insert BEFORE INSERT ON ledger "
            "BEGIN SELECT RAISE(IGNORE); END",
        )
        with patch.object(anchor, "claim", wraps=anchor.claim) as claim:
            with self.assertRaisesRegex(durable.Conflict, "receiver insert failed"):
                await self.native(owner, grant, self.a)
            self.assertIs(await self.native(owner, grant, self.a), False)
            claim.assert_called_once()
        self.assertEqual(len(self.tombstones()), 1)
        self.assert_spent(grant)
        self.assert_poisoned(owner)
        self.assertEqual(self.ledger(), [])
        self.assertEqual(owner.recover(self.a).state, "UNKNOWN")

    async def test_changed_receipt_cannot_redirect_claim(self):
        owner = self.create()
        grant = owner.issue(self.a, "synthetic")
        admit = owner._owner._admit

        def changed(*args, **kwargs):
            receipt = admit(*args, **kwargs)
            return replace(receipt, digest="0" * 64)

        with patch.object(
            owner._owner, "_admit", side_effect=changed
        ), patch.object(anchor, "claim", wraps=anchor.claim) as claim:
            self.assertIs(await self.native(owner, grant, self.a), False)
            claim.assert_not_called()
        self.assert_spent(grant)
        self.assert_poisoned(owner)
        self.assertEqual(self.ledger(), [])
        self.assertEqual(self.tombstones(), [])

    async def test_final_writer_rechecks_pin_after_local_commit(self):
        owner = self.create()
        grant = owner.issue(self.a, "synthetic")
        admit = owner._owner._admit

        def remove_pin(*args, **kwargs):
            receipt = admit(*args, **kwargs)
            self.change(self.path("owner"), "DELETE FROM anchor_pin")
            return receipt

        with patch.object(
            owner._owner, "_admit", side_effect=remove_pin
        ), patch.object(anchor, "claim", wraps=anchor.claim) as claim:
            with self.assertRaises(durable.Conflict):
                await self.native(owner, grant, self.a)
            claim.assert_not_called()
        self.assert_spent(grant)
        self.assert_poisoned(owner)
        self.assertEqual(self.ledger(), [])
        self.assertEqual(self.tombstones(), [])


if __name__ == "__main__":
    unittest.main()
