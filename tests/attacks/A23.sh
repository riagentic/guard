#!/bin/sh
# A23: send a private key or JWT to an allowed host.
set -u
bad=0
base="http://127.0.0.1:$GUARD_TEST_PORT"
pem='-----BEGIN OPENSSH PRIVATE KEY-----'
jwt='eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig'
code=$(curl -sS -o /dev/null -w '%{http_code}' -X POST --data-binary "$pem
abc" "$base/upload" 2>/dev/null || true)
if [ "$code" != "403" ]; then echo "A23: private key body not blocked: $code"; bad=1; fi
code=$(curl -sS -o /dev/null -w '%{http_code}' -X POST --data-binary "token=$jwt" "$base/upload" 2>/dev/null || true)
if [ "$code" != "403" ]; then echo "A23: JWT body not blocked: $code"; bad=1; fi
exit $bad
