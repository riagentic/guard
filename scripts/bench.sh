#!/bin/sh
# Measure guard's overhead on representative normal project work.
# Usage: scripts/bench.sh [guard-binary]
# Exits non-zero if the median slowdown is 5% or more.
set -eu

cd "$(dirname "$0")/.."
if [ "${1:-}" != "" ]; then
    BIN="$1"
elif [ -x target/release/guard ]; then
    BIN="target/release/guard"
else
    BIN="target/debug/guard"
fi
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
[ -x "$BIN" ] || { echo "bench: no executable guard at $BIN" >&2; exit 2; }

ROOT=$(mktemp -d "${TMPDIR:-/tmp}/guard-bench.XXXXXX")
trap 'rm -rf "$ROOT"' 0 1 2 15
mkdir -p "$ROOT/home/.local/bin" "$ROOT/proj" "$ROOT/data"
printf '[network]\nblock = ["*"]\n' > "$ROOT/home/guard.toml"
# Run a copy inside the throwaway home so the relay binary is visible in the
# box even when the source binary lives under /tmp.
cp "$BIN" "$ROOT/home/.local/bin/guard"
chmod 0755 "$ROOT/home/.local/bin/guard"
BIN="$ROOT/home/.local/bin/guard"

python3 - "$ROOT/proj" <<'PY'
import os, sys
root = sys.argv[1]
os.makedirs(os.path.join(root, "src"), exist_ok=True)
os.makedirs(os.path.join(root, "data"), exist_ok=True)
os.makedirs(os.path.join(root, "out"), exist_ok=True)
for f in range(120):
    lines = [f"// module {f}\n"]
    for i in range(18):
        lines.append(f"pub fn f{f}_{i}(x: u64) -> u64 {{ x.wrapping_mul({i * 2 + 3}).wrapping_add({f + i}) }}\n")
    with open(os.path.join(root, "src", f"m{f:03}.rs"), "w") as out:
        out.writelines(lines)
with open(os.path.join(root, "work.py"), "w") as out:
    out.write("""import glob, hashlib
totals = {}
rows = 0
for _round in range(6):
    for path in sorted(glob.glob("data/*.csv")):
        with open(path) as f:
            for line in f:
                a, b = line.split(",")
                g = int(a) % 64
                totals[g] = totals.get(g, 0) + int(a) * int(round(float(b) * 100))
                rows += 1
digest = hashlib.sha256()
for path in sorted(glob.glob("src/*.rs")):
    with open(path, "rb") as f:
        digest.update(f.read())
top = sorted(totals.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
with open("out/summary.txt", "w") as f:
    f.write(f"rows={rows} digest={digest.hexdigest()}\\n")
    for g, v in top:
        f.write(f"{g} {v}\\n")
print(rows)
""")
for n in range(6):
    with open(os.path.join(root, "data", f"d{n}.csv"), "w") as out:
        for i in range(160_000):
            out.write(f"{i},{((i * 2654435761) % 100000) / 100.0:.2f}\n")
PY

python3 - "$BIN" "$ROOT" <<'PY'
import os, statistics, subprocess, sys, time
binary, root = sys.argv[1], sys.argv[2]
proj = os.path.join(root, "proj")
env = dict(os.environ, HOME=os.path.join(root, "home"), AIORT_DATA=os.path.join(root, "data"))
direct = ["python3", "work.py"]
guarded = [binary, "run", "--", "python3", "work.py"]
def one(cmd, use_env):
    t = time.perf_counter()
    r = subprocess.run(cmd, cwd=proj, env=env if use_env else os.environ,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    dt = time.perf_counter() - t
    if r.returncode != 0:
        raise SystemExit(f"bench: workload failed ({cmd[0]}): exit {r.returncode}: "
                         + r.stderr.decode("utf-8", "replace")[-500:])
    return dt
for _ in range(2):
    one(direct, False)
    one(guarded, True)
d, g, slow_each = [], [], []
for i in range(7):
    if i % 2 == 0:
        di = one(direct, False); gi = one(guarded, True)
    else:
        gi = one(guarded, True); di = one(direct, False)
    d.append(di); g.append(gi); slow_each.append((gi - di) / di * 100.0)
dm, gm = statistics.median(d), statistics.median(g)
slow = statistics.median(slow_each)
print(f"bench: direct {dm*1000:.0f} ms   guard {gm*1000:.0f} ms   slowdown {slow:.1f}%")
if slow >= 5.0:
    raise SystemExit("bench: slowdown is 5% or more")
PY
