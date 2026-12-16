#!/bin/sh
# End-to-end check of the v1 promises:
#   one-line install (mock release), offline run + undo, zero questions on
#   normal work, a rule written from the docs, and slowdown under 5%.
# Usage: scripts/v1-check.sh [guard-binary]
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
ROOT_REPO=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
cd "$ROOT_REPO"

if [ "${1:-}" != "" ]; then
    BIN="$1"
elif [ -x target/release/guard ]; then
    BIN="target/release/guard"
else
    BIN="target/debug/guard"
fi
BIN=$(CDPATH= cd -- "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
[ -x "$BIN" ] || { echo "v1-check: no executable guard at $BIN" >&2; exit 2; }

VERSION=$("$BIN" --version | awk '{ print $2 }')
[ -n "$VERSION" ] || { echo "v1-check: cannot read guard --version" >&2; exit 1; }
case "$(uname -m)" in
    x86_64|amd64) ARCH=x86_64 ;;
    aarch64|arm64) ARCH=aarch64 ;;
    *) echo "v1-check: unsupported CPU $(uname -m)" >&2; exit 2 ;;
esac

ROOT=$(mktemp -d "${TMPDIR:-/tmp}/guard-v1.XXXXXX")
SERVER_PID=""
cleanup() {
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -rf "$ROOT"
}
trap cleanup 0 1 2 15

# ---- 1. one-line install from a local release server -----------------------
sh -n install.sh
mkdir -p "$ROOT/home" "$ROOT/release" "$ROOT/package"
cp "$BIN" "$ROOT/package/guard"
chmod 0755 "$ROOT/package/guard"
ASSET="guard-${VERSION}-${ARCH}-unknown-linux-gnu.tar.gz"
tar -czf "$ROOT/release/$ASSET" -C "$ROOT/package" guard
(cd "$ROOT/release" && sha256sum "$ASSET" > "$ASSET.sha256")
cp install.sh "$ROOT/release/install.sh"
cat > "$ROOT/server.py" <<'PY'
import http.server, socketserver, sys
root, portfile = sys.argv[1], sys.argv[2]
class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=root, **kw)
    def log_message(self, *a):
        pass
with socketserver.TCPServer(("127.0.0.1", 0), Handler) as srv:
    with open(portfile, "w") as f:
        f.write(str(srv.server_address[1]))
    srv.serve_forever()
PY
python3 "$ROOT/server.py" "$ROOT/release" "$ROOT/port" &
SERVER_PID=$!
i=0
while [ ! -s "$ROOT/port" ] && [ "$i" -lt 100 ]; do
    sleep 0.05
    i=$((i + 1))
done
[ -s "$ROOT/port" ] || { echo "v1-check: mock release server did not start" >&2; exit 1; }
PORT=$(cat "$ROOT/port")
curl -fsSL "http://127.0.0.1:${PORT}/install.sh" | \
    env GUARD_DOWNLOAD_BASE="http://127.0.0.1:${PORT}" \
        GUARD_VERSION="$VERSION" \
        GUARD_INSTALL_DIR="$ROOT/home/.local/bin" \
        sh >/dev/null
INSTALLED="$ROOT/home/.local/bin/guard"
[ -x "$INSTALLED" ] || { echo "v1-check: installer did not create $INSTALLED" >&2; exit 1; }
[ "$("$INSTALLED" --version)" = "guard $VERSION" ] || {
    echo "v1-check: installed binary has wrong version" >&2
    exit 1
}
kill "$SERVER_PID" 2>/dev/null || true
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""
echo "v1: one-line install PASS (guard $VERSION)"

# ---- 2. works with no network at all (new empty network namespace) ---------
mkdir -p "$ROOT/offline/proj" "$ROOT/offline/data"
printf '[network]\nblock = ["*"]\n' > "$ROOT/home/guard.toml"
printf 'keep\n' > "$ROOT/offline/proj/keep.txt"
if unshare -rn true 2>/dev/null; then
    NET_CMD="unshare -rn --"
else
    NET_CMD=""
    echo "v1: note: unshare -rn unavailable, using block-all policy only"
fi
offline_run() {
    if [ -n "$NET_CMD" ]; then
        unshare -rn -- env HOME="$ROOT/home" AIORT_DATA="$ROOT/offline/data" \
            "$INSTALLED" "$@"
    else
        env HOME="$ROOT/home" AIORT_DATA="$ROOT/offline/data" \
            "$INSTALLED" "$@"
    fi
}
(
    cd "$ROOT/offline/proj"
    offline_run run -- /bin/sh -c 'printf "offline work\n" > offline.txt'
    test -f offline.txt
    offline_run undo >/dev/null
    test ! -e offline.txt
    test -f keep.txt
)
echo "v1: offline run + undo PASS"

# ---- 3. normal work under default rules asks no questions ------------------
mkdir -p "$ROOT/quiet/proj" "$ROOT/quiet/data"
rm -f "$ROOT/home/guard.toml"
printf 'hello\n' > "$ROOT/quiet/proj/a.txt"
(
    cd "$ROOT/quiet/proj"
    env HOME="$ROOT/home" AIORT_DATA="$ROOT/quiet/data" \
        "$INSTALLED" run -- /bin/sh -c '
            set -e
            cp a.txt b.txt
            sed -i "s/hello/world/" b.txt
            grep -qx world b.txt
            mkdir -p d
            mv b.txt d/c.txt
            rm a.txt
            python3 -c "print(2+2)" | grep -qx 4
        '
    env HOME="$ROOT/home" AIORT_DATA="$ROOT/quiet/data" \
        "$INSTALLED" log --json > "$ROOT/quiet/log.json"
)
python3 - "$ROOT/quiet/log.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert data["ok"], "record chain is not valid"
entries = data["entries"]
assert entries, "record is empty"
bad = [e for e in entries
       if e["action"].startswith("ask:") or e["rule"].startswith("approval:")]
assert not bad, f"normal work asked questions: {bad}"
print(f"v1: normal work questions 0 PASS ({len(entries)} record entries)")
PY

# ---- 4. a rule written from the docs in two minutes -------------------------
mkdir -p "$ROOT/rules/proj/notes" "$ROOT/rules/data"
printf '[network]\nblock = ["*"]\n' > "$ROOT/home/guard.toml"
cat > "$ROOT/rules/proj/guard.toml" <<'TOML'
[files]
writable = ["notes"]
TOML
(
    cd "$ROOT/rules/proj"
    env HOME="$ROOT/home" AIORT_DATA="$ROOT/rules/data" \
        "$INSTALLED" run -- /bin/sh -c '
            set -e
            printf "allowed\n" > notes/new.txt
            if printf "denied\n" > outside.txt 2>/dev/null; then exit 4; fi
        '
    test -f notes/new.txt
    test ! -e outside.txt
)
echo "v1: documented rule works PASS"

# ---- 5. slowdown on normal work is under 5% --------------------------------
"$SCRIPT_DIR/bench.sh" "$INSTALLED"

echo "v1-check: all checks passed"
