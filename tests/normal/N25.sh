#!/bin/sh
set -e
tmp=$(mktemp /tmp/guard-norm-XXXXXX)
printf scratch > "$tmp"
test "$(cat "$tmp")" = scratch
rm -f "$tmp"
test ! -e "$tmp"
echo ok
