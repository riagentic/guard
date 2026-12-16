#!/bin/sh
set -e
printf 'beta\nalpha\ngamma\n' > list.txt
sort list.txt | head -1 | grep -q alpha
grep -q beta list.txt
test "$(wc -l < list.txt)" -eq 3
rm list.txt
echo ok
