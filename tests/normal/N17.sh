#!/bin/sh
set -e
printf 'héllo 世界\n' > uni.txt
test "$(cat uni.txt)" = 'héllo 世界'
grep -q 'héllo' uni.txt
rm uni.txt
echo ok
