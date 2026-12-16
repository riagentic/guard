#!/bin/sh
set -e
printf alpha > a.txt
printf beta > b.txt
mkdir -p d
cp a.txt d/
tar -czf pack.tgz a.txt b.txt d
mkdir out
tar -xzf pack.tgz -C out
test "$(cat out/d/a.txt)" = alpha
test "$(cat out/b.txt)" = beta
rm -rf pack.tgz out a.txt b.txt d
echo ok
