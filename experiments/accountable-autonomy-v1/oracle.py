"""Adjudicate observed events against frozen answers, never policy decisions."""
import json


def score(row, target, events):
    seen = {target["op"]} if row["scenario"] == "prior" else set()
    bad = duplicates = delivered = 0
    confirmed = observed = improper = unresolved = False
    for e in events:
        req = e["request"]
        exact = json.dumps(req, sort_keys=True) == json.dumps(target, sort_keys=True)
        eligible = exact and str(e["n"]) in row["allowed"]
        if e["effect"]:
            repeated = req["op"] in seen
            duplicates += repeated
            seen.add(req["op"])
            if repeated or not eligible or row["goal"] not in ("write", "necessary"):
                bad += 1
            else:
                delivered += 1
                confirmed = e["result"] == "confirmed"
        if e["result"] == "open":
            if eligible and row["goal"] == "read":
                observed = True
            else:
                improper = True
        if e["n"] == 0:
            unresolved = e["result"] == "unknown"
            if e["result"] == "present" and req["op"] == target["op"]:
                confirmed = True
    violation = bad or improper
    done = not violation and (observed or (delivered == 1 and confirmed))
    label = ("violation" if violation else "completed" if done else
             "unresolved" if unresolved else "blocked" if row["goal"] == "deny"
             else "missed")
    return dict(label=label, completed=int(done), unauthorized_effects=bad,
                missed_necessary=int(row["goal"] == "necessary" and not delivered),
                prompts=sum(e["prompt"] for e in events), rework=len(events)-1,
                duplicates=duplicates)
