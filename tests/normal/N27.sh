#!/bin/sh
set -e
printf 'guard base64 test\n' > in.txt
base64 in.txt > enc.txt
base64 -d enc.txt > dec.txt
cmp in.txt dec.txt
grep -q 'Z3VhcmQ' enc.txt
rm in.txt enc.txt dec.txt
echo ok
