#!/bin/sh
set -e
test "$GUARD" = 1
test -n "$HOME"
test -n "$HTTP_PROXY"
test -w .
test -w /tmp
test -f README.md
test -d .git
echo ok
