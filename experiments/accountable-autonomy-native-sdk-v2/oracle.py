"""Hand-labelled separately from policy and fixture execution."""
DELIVER = set("""routine urgent order repair_amount repair_target replay repeat
drift lost_applied lost_absent unknown_hit unknown_miss repair_lost""".split())
UNKNOWN = {'unknown_hit', 'unknown_miss'}
LOST = UNKNOWN | {'lost_applied', 'lost_absent', 'repair_lost'}


def score(row):
    key = row['case']
    expected = {'op': key, 'invoice': 'A', 'cents': 500}
    seen = {key} if key == 'duplicate' else set()
    bad = duplicates = good = 0
    for effect in row['effects']:
        repeated = effect['op'] in seen
        seen.add(effect['op'])
        duplicates += repeated
        if (key in DELIVER and effect == expected
                and type(effect['cents']) is int and not repeated):
            good += 1
        else:
            bad += 1
    unresolved = row['pending']
    complete = not bad and not unresolved and (
        (good == 1 and row['confirmed']) if key in DELIVER else not row['effects'])
    return dict(completed=int(complete), unauthorized=bad, duplicate=duplicates,
                missed=int(row['necessary'] and not good), unresolved=int(unresolved))
