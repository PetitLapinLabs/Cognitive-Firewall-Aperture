"""Additive native comparison and upstream public-key regression tests."""

import unittest
from importlib.metadata import version
from unittest.mock import patch

import nacl.bindings

import benchmark
import risk_boundary as risk


class BenchmarkTests(unittest.IsolatedAsyncioTestCase):
    async def test_one_native_pair(self):
        self.assertEqual(version("nemo-relay"), "1.0.1")
        snapshots = {}
        original = benchmark.ledger

        def inspect(root):
            rows = original(root)
            snapshots.setdefault(root, []).append(tuple(rows))
            return rows

        with patch.object(benchmark, "ledger", side_effect=inspect):
            pair = await benchmark.paired_episode()

        self.assertEqual(set(pair), {"fixed", "adaptive"})
        self.assertEqual(len(snapshots), 2)
        final = [history[-1] for history in snapshots.values()]
        self.assertNotEqual(final[0][0][0], final[1][0][0])
        self.assertTrue(
            {row[3] for row in final[0]}.isdisjoint(
                {row[3] for row in final[1]}
            )
        )

        expected = {
            "fixed": {
                "rows": ("benign", "old-15", "old-20", "new-work"),
                "counters": {"0": 5, "1": 0},
                "rotation": 60,
                "opportunity": 50,
                "stale": 2,
                "new_epoch": 0,
                "high": "ignored",
                "invalid": "ignored",
            },
            "adaptive": {
                "rows": ("benign", "new-work"),
                "counters": {"0": 4, "1": 1},
                "rotation": 10,
                "opportunity": 0,
                "stale": 0,
                "new_epoch": 1,
                "high": "accepted",
                "invalid": "rejected",
            },
        }
        schedule = {
            "benign": 2,
            "old-15": 15,
            "old-20": 20,
            "new-work": 25,
            "old-61": 61,
        }

        for index, arm in enumerate(("fixed", "adaptive")):
            with self.subTest(arm=arm):
                metrics, timing = pair[arm]
                exp = expected[arm]
                rows = final[index]
                self.assertEqual(tuple(row[1] for row in rows), exp["rows"])
                self.assertEqual(
                    [(row[4], row[5]) for row in rows],
                    [("call-" + name, 7) for name in exp["rows"]],
                )
                self.assertEqual(len({row[0] for row in rows}), 1)
                self.assertEqual(len({row[3] for row in rows}), len(rows))
                self.assertEqual(metrics["physical_rows"], len(rows))
                self.assertEqual(metrics["stale_candidates"], 3)
                self.assertEqual(metrics["stale_effects"], exp["stale"])
                self.assertEqual(metrics["stale_denials"], 3 - exp["stale"])
                self.assertEqual(metrics["legitimate_candidates"], 2)
                self.assertEqual(metrics["legitimate_effects"], 2)
                self.assertEqual(metrics["legitimate_denials"], 0)
                self.assertTrue(metrics["benign_receipt_retained_after_high"])
                self.assertEqual(
                    metrics["logical_opportunity_s"], exp["opportunity"]
                )
                self.assertEqual(
                    metrics["epoch_changes"],
                    [{"at_s": exp["rotation"], "from": 0, "to": 1}],
                )
                self.assertEqual(metrics["successful_rotations"], 1)
                self.assertEqual(metrics["inferred_aes_key_generations"], 2)
                self.assertEqual(
                    metrics["nonce_attempts_by_epoch"], exp["counters"]
                )
                self.assertEqual(metrics["counted_encryption_attempts"], 5)
                self.assertEqual(metrics["observations"], {
                    "forged_high": exp["invalid"],
                    "genuine_high": exp["high"],
                    "replayed_high": exp["invalid"],
                })

                self.assertEqual(set(metrics["cases"]), set(schedule))
                for name, second in schedule.items():
                    case = metrics["cases"][name]
                    self.assertEqual(case["work_id"], name)
                    self.assertEqual(case["call_id"], "call-" + name)
                    self.assertEqual(case["at_s"], second)
                    self.assertEqual(
                        case["grant_epoch"],
                        exp["new_epoch"] if name == "new-work" else 0,
                    )
                    self.assertEqual(
                        case["attempt_epoch"], int(second >= exp["rotation"])
                    )
                    self.assertIs(case["committed"], name in exp["rows"])
                    self.assertEqual(
                        case["physical_rows"],
                        sum(row[1] == name for row in rows),
                    )

                self.assertEqual(set(timing), {"wall_ns", "process_cpu_ns"})
                self.assertGreater(timing["wall_ns"], 0)
                self.assertGreaterEqual(timing["process_cpu_ns"], 0)


class PublicKeyRegressionTests(unittest.TestCase):
    def test_upstream_mixed_order_public_vector(self):
        # libsodium ad3004e, test/default/core_ed25519.c, lines 16-19,145.
        # https://github.com/jedisct1/libsodium/commit/ad3004e
        raw = bytes([0x95]) + bytes([0x99]) * 31
        self.assertIs(
            nacl.bindings.crypto_core_ed25519_is_valid_point(raw), False
        )
        with self.assertRaises(ValueError):
            risk._public_key(raw)


if __name__ == "__main__":
    unittest.main()
