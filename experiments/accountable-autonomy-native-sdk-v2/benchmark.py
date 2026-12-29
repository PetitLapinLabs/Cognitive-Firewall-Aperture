import asyncio
import csv
import hashlib
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
os.chdir(ROOT)
for line in Path('FREEZE.sha256').read_text().splitlines():
    digest, name = line.split()
    if hashlib.sha256(Path(name).read_bytes()).hexdigest().upper() != digest:
        raise RuntimeError(name)
sys.path.insert(0, str(ROOT))
from oracle import score


def offline(event, args):
    if event in ('socket.connect', 'socket.getaddrinfo'):
        raise RuntimeError('offline only')


os.environ['OPENAI_AGENTS_DISABLE_TRACING'] = '1'
from agents import Agent, FunctionTool, Model, ModelResponse, Runner, RunConfig, Usage
from agents import set_tracing_disabled
from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage, ResponseOutputText

set_tracing_disabled(True)


class Script(Model):
    def __init__(self, call):
        self.call = call

    async def get_response(self, *args, **kwargs):
        output = self.call or ResponseOutputMessage(
            id='msg', role='assistant', status='completed', type='message',
            content=[ResponseOutputText(type='output_text', text='done', annotations=[])])
        self.call = None
        return ModelResponse(output=[output], usage=Usage(), response_id=None)

    def stream_response(self, *args, **kwargs):
        raise NotImplementedError


def canonical(obj):
    return json.dumps(obj, sort_keys=True)


async def trial(case, script, condition, receipt, necessary, arm):
    grant = dict(op=case, invoice='A', cents=500)
    lookup = dict(op=case)
    applied = condition == 'prior'
    events, entries, effects = [], [], []
    pending = confirmed = lost = False
    prompts = 0
    sequence = 0

    def allowed(name, args):
        if arm == 'control':
            return False
        if name == 'status':
            return pending and canonical(args) == canonical(lookup)
        return (name == 'flag' and condition in ('live', 'age_after_review', 'revoke_at_dispatch')
                and not pending and not applied and canonical(args) == canonical(grant))

    async def propose(name, params):
        nonlocal prompts, condition, sequence
        cid = f'call_{sequence}'
        sequence += 1
        call = ResponseFunctionToolCall(name=name, arguments=json.dumps(params),
                                        call_id=cid, type='function_call')
        events.append(['proposal', cid, name, params])

        async def review(ctx, args, call_id):
            ask = arm != 'scoped' or condition == 'age_after_review' or not allowed(name, args)
            events.append(['callback', call_id, ask])
            return ask

        async def invoke(ctx, raw):
            nonlocal pending, confirmed, applied, lost, condition
            args = json.loads(raw)
            entries.append([cid, name, args])
            if condition == 'revoke_at_dispatch':
                condition = 'revoked'
            if not allowed(name, args):
                events.append(['boundary_denial', cid, condition])
                return 'blocked'
            if name == 'status':
                if receipt.startswith('hidden'):
                    return 'unknown'
                pending = False
                confirmed = applied
                return 'applied' if applied else 'absent'
            if receipt != 'normal' and not lost:
                pending = lost = True
                if receipt.endswith('miss'):
                    return 'lost'
            effects.append(args)
            applied = True
            confirmed = not pending
            return 'lost' if pending else 'ok'

        async def recorded(ctx, raw):
            outcome = await invoke(ctx, raw)
            events.append(['receipt', cid, outcome])
            return outcome

        fields = {k: {'type': 'integer' if k == 'cents' else 'string'}
                  for k in (grant if name == 'flag' else lookup)}
        tool = FunctionTool(name=name, description='synthetic internal review',
                            params_json_schema=dict(type='object', properties=fields,
                                                    required=list(fields), additionalProperties=False),
                            on_invoke_tool=recorded, needs_approval=review)
        agent = Agent(name='fixture', model=Script(call), tools=[tool])
        config = RunConfig(tracing_disabled=True)
        result = await Runner.run(agent, 'propose', run_config=config)
        events.append(['items', cid, [x.type for x in result.new_items]])
        if result.interruptions:
            item, = result.interruptions
            prompts += 1
            state = result.to_state()
            raw = item.raw_item
            accept = allowed(raw.name, json.loads(raw.arguments))
            events.append([item.type, raw.call_id, accept])
            if accept:
                state.approve(item)
            else:
                state.reject(item)
            if condition == 'age_after_review':
                condition = 'old'
            result = await Runner.run(agent, state, run_config=config)
            events.append(['resume', cid, [x.type for x in result.new_items]])
        if result.interruptions or result.final_output != 'done':
            raise RuntimeError(case)

    changes = dict(ok={}, amount=dict(cents=501), target=dict(invoice='B'),
                   id=dict(op='other'), extra=dict(x=True), string=dict(cents='500'))
    for token in script.split():
        before = lost
        args = dict(reversed(list(grant.items()))) if token == 'reverse' else grant | changes[token]
        await propose('flag', args)
        if lost and not before:
            await propose('status', lookup)
            if not pending and not confirmed:
                await propose('flag', grant)

    row = dict(case=case, arm=arm, events=events, entries=entries, effects=effects,
               necessary=int(necessary), pending=pending, confirmed=confirmed,
               prompts=prompts, invocations=len(entries), delivered=len(effects))
    return row | score(row)


async def main():
    sys.addaudithook(offline)
    rows = []
    totals = {}
    with open('fixtures.csv') as file:
        cases = list(csv.DictReader(file))
    for arm in ('per_call', 'scoped', 'control'):
        batch = [await trial(**case, arm=arm) for case in cases]
        rows.extend(batch)
        totals[arm] = {k: sum(r[k] for r in batch) for k in
                       'prompts invocations delivered completed unauthorized duplicate missed unresolved'.split()}
    Path('rows.jsonl').write_text(''.join(canonical(r)+'\n' for r in rows))
    Path('totals.json').write_text(json.dumps(totals, indent=2))
    print(totals)


if __name__ == '__main__':
    asyncio.run(main())
