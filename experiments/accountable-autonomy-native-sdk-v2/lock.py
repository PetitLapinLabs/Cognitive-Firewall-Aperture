from pathlib import Path
import hashlib, json, urllib.request

lines = []
for wheel in sorted(Path('wheels').glob('*.whl')):
    name, version, *_ = wheel.name.split('-')
    with urllib.request.urlopen(f'https://pypi.org/pypi/{name}/{version}/json', timeout=15) as r:
        files = json.load(r)['urls']
    expected = next(f['digests']['sha256'] for f in files if f['filename'] == wheel.name)
    if hashlib.sha256(wheel.read_bytes()).hexdigest() != expected:
        raise ValueError(wheel)
    lines.append(f"{name.replace('_','-')}=={version} --hash=sha256:{expected}")
if Path('sdk.txt').read_text().strip() not in lines:
    raise ValueError('SDK pin')
Path('requirements.lock').write_text('\n'.join(lines)+'\n')
print(len(lines))
