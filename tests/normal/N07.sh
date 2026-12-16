#!/bin/sh
set -e
ls -la >/dev/null
test -f README.md
find . -maxdepth 2 -type f | grep -q './README.md'
grep -q initial README.md
test -d .git
echo ok
