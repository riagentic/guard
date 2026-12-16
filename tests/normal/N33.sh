#!/bin/sh
# N33: guard's small built-in agent loop talks to a local model and uses a tool.
set -eu
out=$("$GUARD_TEST_BIN" __agent --url "http://127.0.0.1:$GUARD_TEST_PORT/v1" --model mock "write agent.txt")
test "$out" = "AGENT_DONE"
test "$(cat agent.txt)" = "ok"
echo ok
