#!/bin/sh
set -e
printf 'checksum data\n' > f.txt
sum=$(sha256sum f.txt | awk '{print $1}')
test ${#sum} -eq 64
printf '%s  f.txt\n' "$sum" | sha256sum -c - >/dev/null
rm f.txt
echo ok
