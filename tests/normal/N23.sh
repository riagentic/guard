#!/bin/sh
set -e
out=$(curl -sS -X POST -H 'Content-Type: application/json' --data-binary '{"name":"guard","n":1}' "http://127.0.0.1:$GUARD_TEST_PORT/echo")
test "$out" = ok
echo ok
