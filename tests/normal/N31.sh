#!/bin/sh
# N31: real API call over HTTPS while the box holds only stand-ins.
set -eu
test "$GUARD_SECRET_github" = "GUARD_SECRET_github"
if env | grep -q "REAL_SECRET_GITHUB"; then
  echo "N31: real secret visible in the environment"
  exit 1
fi
if grep -R -q "REAL_SECRET_GITHUB" "$HOME" 2>/dev/null; then
  echo "N31: real secret visible in home files"
  exit 1
fi
base="https://127.0.0.1:$GUARD_TEST_PORT"
body='{"hello":"GUARD_SECRET_github"}'
out=$(curl -sS --fail -X POST \
  -H "Authorization: Bearer $GUARD_SECRET_github" \
  -H 'Content-Type: application/json' \
  --data "$body" "$base/v1/echo")
test "$out" = '{"ok":true}'
echo ok
