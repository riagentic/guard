#!/bin/sh
set -e
printf 'one two\nthree four\n' > words.txt
sed 's/two/TWO/' words.txt > out.txt
grep -q TWO out.txt
awk '{print NR, NF}' words.txt | grep -q '^2 2$'
sha256sum words.txt > sum.txt
sha256sum -c sum.txt >/dev/null
rm words.txt out.txt sum.txt
echo ok
