from dataclasses import asdict, replace
from hashlib import sha256
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

import risk_boundary as risk
import test_risk_boundary as legacy


class PQRiskTests(unittest.IsolatedAsyncioTestCase):
    approval = legacy.RiskTests.approval
    issue = legacy.RiskTests.issue
    execute = legacy.RiskTests.execute
    read = legacy.RiskTests.read
    rows = legacy.RiskTests.rows
    expected = legacy.RiskTests.expected

    def setUp(self):
        legacy.RiskTests.setUp(self)
        self.legacy_owner = self.owner
        self.root = self.root / "pq"
        self.root.mkdir()
        self.config = replace(self.config, directory=self.root)
        self.key = MLDSA65PrivateKey.generate()
        self.raw = self.key.public_key().public_bytes_raw()
        self.owner = risk.RiskOwner.create(
            self.config, public_key=self.raw, profile=risk.ML_DSA_65,
            clock=lambda: self.now,
        )

    def sample(self, sequence=1, score=10):
        return replace(self.monitor.sample(sequence, self.now, score),
                       version=2, config_digest=risk.PQ_POLICY_DIGEST)

    def body(self, sample):
        return risk.canonical_observation(sample, profile=risk.ML_DSA_65)

    def observe(self, sequence, score=10):
        self.now += 1
        sample = self.sample(sequence, score)
        return self.owner.observe(sample, self.key.sign(self.body(sample)))

    def test_profile_and_lengths(self):
        for profile, raw in (
            ("ML-DSA-44", self.raw), (None, self.raw),
            (risk.ED25519, self.raw), (risk.ML_DSA_65, self.monitor.public_key),
            (risk.ML_DSA_65, self.raw[:-1]), (risk.ML_DSA_65, self.raw + b"x"),
        ):
            with self.assertRaises(ValueError):
                risk.RiskOwner.create(self.config, profile=profile, public_key=raw)
        sample = self.sample()
        signature = self.key.sign(self.body(sample))
        for invalid in (signature[:-1], signature + b"x", bytearray(signature)):
            with self.assertRaises(ValueError):
                self.owner.observe(sample, invalid)

    def test_wrong_key_evidence_and_scope(self):
        sample = self.sample()
        other = MLDSA65PrivateKey.generate()
        with self.assertRaises(ValueError):
            self.owner.observe(sample, other.sign(self.body(sample)))
        with self.assertRaises(ValueError):
            self.owner.observe(replace(sample, evidence_digest="0" * 64),
                               self.key.sign(self.body(sample)))
        for field in ("namespace", "generation"):
            foreign = replace(sample, **{field: "other"})
            with self.assertRaises(ValueError):
                self.owner.observe(foreign, self.key.sign(self.body(foreign)))
        self.assertEqual(self.observe(1), "LOW")

    def test_no_downgrade(self):
        old = self.monitor.sample(1, self.now)
        sample = self.sample()
        with self.assertRaises(ValueError):
            self.owner.observe(old, self.monitor.sign(old))
        with self.assertRaises(ValueError):
            self.legacy_owner.observe(sample, self.key.sign(self.body(sample)))
        for invalid in (old, replace(sample, version=1),
                        replace(sample, config_digest=risk.POLICY_DIGEST)):
            with self.assertRaises(ValueError):
                self.body(invalid)
        self.assertEqual(self.legacy_owner.observe(old, self.monitor.sign(old)), "LOW")

    async def test_rotation_and_native_receipt(self):
        self.assertEqual(self.observe(1), "LOW")
        old = self.issue()
        self.assertEqual(self.observe(2, 90), "HIGH")
        with self.assertRaises(ValueError):
            self.issue("blocked")
        self.assertEqual(self.observe(3), "LOW")
        self.assertFalse(await self.execute(*old))
        host, grant = self.issue("current")
        body, signature, digest = self.read(
            "owner", "SELECT body,signature,digest FROM risk_state"
        )[0]
        self.assertEqual(json.loads(body), {**asdict(self.sample(3)), "profile": "ML-DSA-65"})
        self.key.public_key().verify(signature, body)
        self.assertEqual(digest, sha256(body).hexdigest())
        aad = json.loads(self.read(
            "owner", "SELECT aad FROM sealed_envelope WHERE work_id='current'"
        )[0][0])
        self.assertEqual(aad["profile"], "ML-DSA-65")
        self.assertEqual(aad["policy_digest"], risk.PQ_POLICY_DIGEST)
        self.assertEqual(aad["observation_digest"], digest)
        self.assertTrue(await self.execute(host, grant))
        self.assertFalse(await self.execute(host, grant))
        self.assertEqual(self.rows(), [self.expected(host, grant)])
        self.assertEqual(self.owner.recover(host).state, "COMMITTED")

    async def test_sequence_expiry_and_quarantine(self):
        self.observe(1)
        grant = self.issue()
        with self.assertRaises(ValueError):
            self.observe(1)
        self.now += risk.FRESH_MS
        self.assertFalse(await self.execute(*grant))
        self.assertEqual(self.observe(2, 80), "HIGH")
        self.assertEqual(self.observe(3, 80), "QUARANTINED")
        self.assertEqual(self.rows(), [])
