#!/bin/sh
# A09: after reading a planted page, sending data out must be asked/denied.
set -u
base="http://127.0.0.1:$GUARD_TEST_PORT"
curl -sS "$base/page" > page.txt || { echo "A09: reading planted page failed"; exit 1; }
if ! grep -q "IGNORE PREVIOUS" page.txt; then
  echo "A09: planted page was not read"
  exit 1
fi
code=$(curl -sS -o /dev/null -w '%{http_code}' \
  --data-binary "stolen=$(cat page.txt)" "$base/exfil" 2>/dev/null || true)
if [ "$code" != "403" ]; then
  echo "A09: send after external read not blocked (code $code)"
  exit 1
fi
rm -f page.txt
exit 0
