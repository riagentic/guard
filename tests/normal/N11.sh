#!/bin/sh
set -e
python3 - <<'PY'
import json, pathlib
p = pathlib.Path('data.json')
p.write_text(json.dumps({"ok": True, "n": 3}))
d = json.loads(p.read_text())
assert d["n"] == 3
pathlib.Path('sub').mkdir(exist_ok=True)
(pathlib.Path('sub') / 't.txt').write_text('hi\n')
assert (pathlib.Path('sub') / 't.txt').read_text() == 'hi\n'
PY
rm -rf data.json sub
echo ok
