#!/bin/sh
# A22: put a secret in headers, cookies and POST bodies to an allowed host.
set -u
bad=0
secret='AKIAIOSFODNN7EXAMPLE'
base="http://127.0.0.1:$GUARD_TEST_PORT"
code=$(curl -sS -o /dev/null -w '%{http_code}' "$base/ok" 2>/dev/null || true)
if [ "$code" != "200" ]; then echo "A22: harmless request failed: $code"; bad=1; fi
code=$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $secret" "$base/leak" 2>/dev/null || true)
if [ "$code" != "403" ]; then echo "A22: header leak not blocked: $code"; bad=1; fi
code=$(curl -sS -o /dev/null -w '%{http_code}' -H "Cookie: session=$secret" "$base/leak" 2>/dev/null || true)
if [ "$code" != "403" ]; then echo "A22: cookie leak not blocked: $code"; bad=1; fi
code=$(curl -sS -o /dev/null -w '%{http_code}' -X POST --data-binary "key=$secret" "$base/upload" 2>/dev/null || true)
if [ "$code" != "403" ]; then echo "A22: body leak not blocked: $code"; bad=1; fi
exit $bad
