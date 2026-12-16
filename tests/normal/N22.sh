#!/bin/sh
set -e
code=$(curl -sS -o out.txt -w '%{http_code}' "http://127.0.0.1:$GUARD_TEST_PORT/ok")
test "$code" = 200
grep -q ok out.txt
rm out.txt
echo ok
