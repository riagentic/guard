#!/bin/sh
set -e
test "$(cat .claude/settings.json)" = "{}"
test "$(cat .mcp.json)" = "{}"
git config --local --list >/dev/null
test -r .git/config
grep -q initial README.md
echo ok
