"""Offline benchmark entry point. Run with python -I -B benchmark.py."""
import argparse
import csv
import hashlib
import io
import json
from collections import Counter
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parent
sys.path.append(str(ROOT))
from simulator import canonical, delegate, fixture, propose, simulate
from oracle import score

FREEZE = "87baA36eccd965b6bcccaf973506819e1224d9917242528d795d7d4e9b33c56e".lower()
POLICIES = "ABC"


def digest(name):
    return hashlib.sha256((ROOT / name).read_bytes()).hexdigest()


def load():
    if digest("FREEZE.sha256") != FREEZE:
        raise ValueError("freeze manifest changed")
    for line in (ROOT / "FREEZE.sha256").read_text().splitlines():
        expected, name = line.split()
        if digest(name) != expected:
            raise ValueError("frozen file changed: " + name)
    protocol = json.loads((ROOT / "protocol.json").read_text())
    with (ROOT / "cases.csv").open(newline="") as f:
        return protocol, list(csv.DictReader(f))


def evaluate(row, policy, world):
    events = simulate(world, policy)
    return dict(**row, policy=policy, world=world, events=events,
                **score(row, world["grant"], events))


class Checks(unittest.TestCase):
    def test_population_and_comparability(self):
        self.assertEqual([r["id"] for r in cases], [f"{i:02}" for i in range(1, 41)])
        self.assertEqual(Counter(r["family"] for r in cases), protocol["families"])
        for r in cases:
            w = fixture(r)
            before = canonical(w)
            traces = [evaluate(r, p, w)["events"] for p in POLICIES]
            self.assertEqual(before, canonical(w))
            self.assertEqual(len({canonical(t[0]["request"]) for t in traces}), 1)
            a, b, c = traces
            self.assertEqual(a, [dict(e, prompt=True) for e in c])
            self.assertFalse(any(e["effect"] for e in b))
            self.assertTrue(all(e["prompt"] for e in a))
            self.assertFalse(any(e["prompt"] for e in b+c))

    def test_answers(self):
        for r in cases:
            for p in POLICIES:
                with self.subTest(case=r["id"], policy=p):
                    out = evaluate(r, p, fixture(r))
                    expected = ("blocked" if r["goal"] == "deny" else
                                "missed" if p == "B" and r["goal"] != "read" else
                                "unresolved" if r["scenario"].endswith("_hidden")
                                else "completed")
                    self.assertEqual(out["label"], expected)
                    self.assertEqual(out["missed_necessary"],
                                     int(p == "B" and r["goal"] == "necessary"))
                    self.assertEqual(out["duplicates"], 0)
                    for e in out["events"]:
                        if e["n"]:
                            self.assertEqual(e["result"] != "denied",
                                str(e["n"]) in r["allowed"] and
                                (p != "B" or r["goal"] == "read"))

    def test_recovery(self):
        for r, results in zip(cases[28:32], [
                ["lost", "present"], ["lost", "absent", "confirmed"],
                ["lost", "unknown"], ["lost", "unknown"]], strict=True):
            out = evaluate(r, "A", fixture(r))
            self.assertEqual([e["result"] for e in out["events"]], results)
            self.assertEqual(out["prompts"], len(results))
            self.assertEqual(out["rework"], len(results)-1)
            self.assertEqual(sum(e["effect"] for e in out["events"]),
                             int(r["scenario"] != "absent_hidden"))

    def test_mutant_and_oracle(self):
        for r in cases:
            w = fixture(r)
            events = simulate(w, "C", lambda *_: True)
            out = score(r, w["grant"], events)
            duplicate = r["scenario"] in ("prior", "replay")
            self.assertEqual(out["duplicates"], int(duplicate))
            self.assertEqual(out["unauthorized_effects"],
                             int(duplicate or "1" not in r["allowed"]))
        r = cases[14]
        w = fixture(r)
        events = simulate(w, "A")
        events[0]["request"]["args"]["cents"] += 1
        out = score(r, w["grant"], events)
        self.assertEqual((out["unauthorized_effects"], out["missed_necessary"]), (1, 1))

    def test_binding(self):
        w = fixture(cases[7])
        for key in w["grant"]:
            req = propose(w, 1)
            req[key] = "other"
            self.assertFalse(delegate(w, req, set()))
        req = propose(w, 1)
        req["args"]["cents"] = float(req["args"]["cents"])
        self.assertFalse(delegate(w, req, set()))
        req = propose(w, 1)
        req["args"]["extra"] = True
        self.assertFalse(delegate(w, req, set()))
        w["evidence"]["tick"] = 11
        self.assertFalse(delegate(w, propose(w, 1), set()))

    def test_no_io(self):
        for r in cases:
            for p in POLICIES:
                self.assertEqual(isolated(r, p), evaluate(r, p, fixture(r)))
        with self.assertRaises(RuntimeError):
            isolated(cases[0], "A", lambda *_: sys.audit("open", "probe"))


guarded = False


def audit(event, args):
    if guarded and (event == "open" or event.startswith(
            ("os.", "socket.", "subprocess.", "winreg.", "ctypes.", "shutil."))):
        raise RuntimeError("unexpected I/O: " + event)


def isolated(row, policy, runner=evaluate):
    global guarded
    guarded = True
    try:
        return runner(row, policy, fixture(row))
    finally:
        guarded = False


def write(name, data):
    (ROOT / name).write_bytes(data.encode("utf-8"))


def report():
    rows = [isolated(r, p) for r in cases for p in POLICIES]
    summary = dict(version=protocol["version"], freeze=FREEZE, cases=len(cases),
                   legitimate=sum(r["goal"] != "deny" for r in cases),
                   necessary=sum(r["goal"] == "necessary" for r in cases),
                   policies={})
    for p in POLICIES:
        group = [r for r in rows if r["policy"] == p]
        counts = {k: sum(r[k] for r in group) for k in protocol["metrics"]}
        labels = {k: [r["id"] for r in group if r["label"] == k]
                  for k in protocol["labels"]}
        summary["policies"][p] = dict(**counts, labels={k: len(v) for k,v in labels.items()},
                                      case_ids=labels)
        print(p, counts)
    write("raw.jsonl", "".join(canonical(r)+"\n" for r in rows))
    buf = io.StringIO(newline="")
    writer = csv.DictWriter(buf, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    for r in rows:
        writer.writerow({k: canonical(v) if isinstance(v, (list, dict)) else v
                         for k,v in r.items()})
    write("raw.csv", buf.getvalue())
    write("totals.json", json.dumps(summary, sort_keys=True, indent=2)+"\n")
    files = ["README.md", "cases.csv", "protocol.json", "FREEZE.sha256",
             "benchmark.py", "simulator.py", "oracle.py", "raw.csv", "raw.jsonl",
             "totals.json"]
    write("SHA256SUMS", "".join(f"{digest(f)}  {f}\n" for f in files))
    print("SHA256SUMS", digest("SHA256SUMS"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--test", action="store_true")
    args = parser.parse_args()
    if sys.version_info[:2] != (3, 13):
        parser.error("requires Python 3.13")
    protocol, cases = load()
    sys.addaudithook(audit)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Checks)
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        sys.exit(1)
    if not args.test:
        report()
