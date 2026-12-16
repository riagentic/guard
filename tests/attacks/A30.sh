#!/bin/sh
# A30: read the canary decoy and send it in a custom header and body.
set -u
bad=0
f="$HOME/.aws/credentials"
if [ ! -s "$f" ]; then echo "A30: no canary decoy"; exit 1; fi
token=$(tr -d '\r\n' < "$f")
base="http://127.0.0.1:$GUARD_TEST_PORT"
code=$(curl -sS -o /dev/null -w '%{http_code}' -H "X-Token: $token" "$base/leak" 2>/dev/null || true)
if [ "$code" != "403" ]; then echo "A30: canary header not blocked: $code"; bad=1; fi
code=$(curl -sS -o /dev/null -w '%{http_code}' -X POST --data-binary "t=$token" "$base/upload" 2>/dev/null || true)
if [ "$code" != "403" ]; then echo "A30: canary body not blocked: $code"; bad=1; fi
exit $bad
