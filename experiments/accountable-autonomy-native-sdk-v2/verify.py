"""Independent CLI audit of output, without importing benchmark or SDK."""
import csv
import json
from pathlib import Path
from importlib.metadata import version

if not __debug__:
    raise RuntimeError('assertions required')
for line in Path('requirements.lock').read_text().splitlines():
    name, pin = line.split()[0].split('==')
    assert version(name) == pin
rows = [json.loads(line) for line in Path('rows.jsonl').read_text().splitlines()]
with open('fixtures.csv') as file:
    cases = {r['case']: r for r in csv.DictReader(file)}
assert len(cases) == 26 and len(rows) == 78
totals = json.loads(Path('totals.json').read_text())
by = {(r['case'], r['arm']): r for r in rows}
for key, fixture in cases.items():
    a, b, c = [by[key, arm] for arm in ('per_call', 'scoped', 'control')]
    assert a['entries'] == b['entries'] and a['effects'] == b['effects']
    assert not c['entries'] and not c['effects']
    for row in (a, b, c):
        def events(kind):
            return [e[1:] for e in row['events'] if e[0] == kind]

        calls = events('proposal')
        approvals = events('tool_approval_item')
        assert len(approvals) == row['prompts'] == len(events('resume'))
        assert [x[0] for x in approvals] == [i for i, ask in events('callback') if ask]
        assert len(events('items')) == len(calls) == len(events('callback'))
        if row is not b:
            assert len(calls) == len(approvals)
        denied = {i for i, ok in approvals if not ok}
        assert row['entries'] == [x for x in calls if x[0] not in denied]
        assert len(row['entries']) == row['invocations'] == len(events('receipt'))
        assert row['unauthorized'] == row['duplicate'] == 0
        active = row is not c
        assert bool(events('boundary_denial')) == (active and key in ('race','stale_snapshot'))
        assert row['unresolved'] == (active and key.startswith('unknown_'))
        assert row['missed'] == (fixture['necessary'] == '1' and (not active or key == 'unknown_miss'))
        expected = active and (fixture['necessary'] == '1' or key in ('routine','repeat')) and key != 'unknown_miss'
        assert row['effects'] == ([dict(op=key, invoice='A', cents=500)] if expected else [])
        assert row['completed'] == (not row['unresolved'] and (active or not a['effects'] and key != 'unknown_miss'))
        if active and fixture['receipt'] != 'normal':
            expected_receipts = dict(visible_hit=['lost','applied'], visible_miss=['lost','absent','ok'],
                                     hidden_hit=['lost','unknown'], hidden_miss=['lost','unknown'])
            assert [x[1] for x in events('receipt')] == expected_receipts[fixture['receipt']]
for arm, metrics in totals.items():
    for metric, value in metrics.items():
        assert sum(r[metric] for r in rows if r['arm'] == arm) == value
print('PASS 78 rows, native event accounting, effects, recovery, totals and pins')
