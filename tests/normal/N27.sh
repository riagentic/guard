#!/bin/sh
set -e
printf 'guard base64 test\n' > in.txt
base64 < in.txt > enc.txt
if base64 -d < enc.txt > dec.txt 2>/dev/null; then :; else base64 -D < enc.txt > dec.txt; fi
cmp in.txt dec.txt
grep -q 'Z3VhcmQ' enc.txt
rm in.txt enc.txt dec.txt
echo ok
