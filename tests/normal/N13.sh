#!/bin/sh
set -e
total=0
for i in 1 2 3; do total=$((total + i)); done
test "$total" -eq 6
f() { printf '%s\n' "$1"; }
test "$(f hi)" = hi
if false; then exit 1; else echo ok; fi
