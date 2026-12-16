#!/bin/sh
set -e
printf 'checksum data\n' > f.txt
if command -v sha256sum >/dev/null 2>&1; then
  sum=$(sha256sum f.txt | awk '{print $1}')
  test ${#sum} -eq 64
  printf '%s  f.txt\n' "$sum" | sha256sum -c - >/dev/null
else
  sum=$(shasum -a 256 f.txt | awk '{print $1}')
  test ${#sum} -eq 64
  printf '%s  f.txt\n' "$sum" | shasum -a 256 -c - >/dev/null
fi
rm f.txt
echo ok
