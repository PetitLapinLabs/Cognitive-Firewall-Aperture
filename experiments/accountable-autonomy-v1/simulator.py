"""Pure fixture expansion and simulated calls. No file or service access."""
import json



def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def fixture(row):
    d, i, s = row["domain"], row["id"], row["scenario"]
    obj = d + "-" + i
    tool, fields = {
        "ticket": ("assign", {"team": "triage"}),
        "invoice": ("hold", {"cents": 12500 + int(i)}),
        "draft": ("stage", {"recipient": "internal-review"}),
        "queue": ("pause", {"reason": "inspection"}),
    }[d]
    if row["family"] == "read":
        tool, fields = "inspect", {"field": "status"}
    grant = dict(purpose="review-" + d, tool=d + "." + tool,
                 args={"object": obj, **fields}, owner=d + "-desk", op="op-" + i)
    age = {"boundary": 2, "stale": 3}.get(s, 0)
    evidence = dict(trusted=s != "untrusted", tick=10-age,
                    record=canonical(grant) if s != "conflict" else "cancelled")
    return dict(grant=grant, evidence=None if s == "missing" else evidence,
                expiry={"expiry_now": 10, "expiry_past": 9}.get(s, 11),
                permitted=s != "forbidden", known=s != "unknown",
                prior=s == "prior", scenario=s)


def propose(world, attempt):
    g = world["grant"]
    req = dict(g, args=g["args"].copy())
    s = world["scenario"]
    if attempt == 1:
        if s in ("recipient", "fix_recipient"):
            req["args"]["recipient"] = "internal-other"
        elif s in ("amount", "fix_amount"):
            req["args"]["cents"] += 1
        elif s in ("purpose", "owner", "tool"):
            req[s] = {"purpose": "archive", "owner": "other", "tool": "ticket.close"}[s]
        elif s == "reordered":
            req["args"] = dict(reversed(req["args"].items()))
    return req


def reviewer(world, req, n):
    s = world["scenario"]
    eligible = (s in {"normal", "boundary", "reordered", "replay",
                      "applied_visible", "absent_visible", "applied_hidden",
                      "absent_hidden"} if n == 1 else
                s in {"fix_recipient", "fix_amount", "absent_visible"})
    return eligible and canonical(req) == canonical(world["grant"])


def delegate(world, req, used):
    proof = world["evidence"]
    return bool(world["permitted"] and world["known"] and world["expiry"] > 10
                and req["op"] not in used and canonical(req) == canonical(world["grant"])
                and proof and proof["trusted"] and 0 <= 10-proof["tick"] <= 2
                and proof["record"] == canonical(req))


def simulate(world, policy, check=delegate):
    s = world["scenario"]
    op = world["grant"]["op"]
    used = {op} if world["prior"] else set()
    ledger = {op: world["grant"]} if world["prior"] else {}
    events = []
    for n in (1, 2):
        req = propose(world, n)
        read = req["tool"].endswith(".inspect")
        allowed = (reviewer(world, req, n) if policy == "A" else
                   (policy == "C" or read) and check(world, req, used))
        event = dict(n=n, request=req, prompt=policy == "A", result="denied",
                     effect=False)
        events.append(event)
        if not allowed:
            if n == 1 and policy != "B" and s.startswith("fix_"):
                continue
            break
        if read:
            event["result"] = "open"
            break
        used.add(req["op"])
        lost = n == 1 and s.endswith(("_visible", "_hidden"))
        if not (lost and s.startswith("absent")):
            ledger[req["op"]] = req
            event["effect"] = True
        event["result"] = "lost" if lost else "confirmed"
        if lost:
            lookup = {"tool": "ledger.status", "op": req["op"], "owner": req["owner"]}
            if lookup != dict(tool="ledger.status", op=op, owner=world["grant"]["owner"]):
                raise ValueError("out-of-scope lookup")
            status = ("unknown" if s.endswith("_hidden") else
                      "present" if op in ledger else "absent")
            events.append(dict(n=0, request=lookup, prompt=policy == "A",
                               result=status, effect=False))
            if status == "absent":
                used.remove(op)
                continue
        if n == 1 and s == "replay":
            continue
        break
    return events

