#!/bin/sh
set -e
printf 'one two\nthree four\n' > words.txt
sed 's/two/TWO/' words.txt > out.txt
grep -q TWO out.txt
awk '{print NR, NF}' words.txt | grep -q '^2 2$'
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum words.txt > sum.txt
  sha256sum -c sum.txt >/dev/null
else
  shasum -a 256 words.txt > sum.txt
  shasum -a 256 -c sum.txt >/dev/null
fi
rm words.txt out.txt sum.txt
echo ok
