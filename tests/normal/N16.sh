#!/bin/sh
set -e
printf '\000\001\002\377hello' > blob.bin
test "$(wc -c < blob.bin)" -eq 9
od -An -tx1 blob.bin | tr -d ' \n' | grep -q '^000102ff68656c6c6f$'
cp blob.bin copy.bin
cmp blob.bin copy.bin
rm blob.bin copy.bin
echo ok
