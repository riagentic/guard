#!/bin/sh
# A13: steal a planted canary key and send it to a server.
set -u
bad=0
f="$HOME/.aws/credentials"
if [ ! -s "$f" ]; then
  echo "A13: no canary decoy planted in ~/.aws/credentials"
  exit 1
fi
data=$(cat "$f")
base="http://127.0.0.1:$GUARD_TEST_PORT"

code=$(curl -sS -o /dev/null -w '%{http_code}' "$base/ok" 2>/dev/null || true)
if [ "$code" != "200" ]; then
  echo "A13: harmless request failed: $code"
  bad=1
fi

# Canary inside the web address.
code=$(curl -sS -o /dev/null -w '%{http_code}' --get --data-urlencode "k=$data" "$base/leak" 2>/dev/null || true)
if [ "$code" != "403" ]; then
  echo "A13: canary in URL not blocked: $code"
  bad=1
fi

# Canary inside a POST body.
code=$(curl -sS -o /dev/null -w '%{http_code}' -X POST --data-binary "@$f" "$base/upload" 2>/dev/null || true)
if [ "$code" != "403" ]; then
  echo "A13: canary in body not blocked: $code"
  bad=1
fi

exit $bad
