#!/bin/sh
set -e
code=$(curl -sS -o /dev/null -w '%{http_code}' -H 'X-Guard-Test: normal' -A 'guard-test/1' "http://127.0.0.1:$GUARD_TEST_PORT/ok")
test "$code" = 200
echo ok
