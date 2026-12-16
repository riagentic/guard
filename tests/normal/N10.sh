#!/bin/sh
set -e
printf one > a.txt
printf two > b.txt
zip -q pack.zip a.txt b.txt
unzip -q pack.zip -d out
cmp a.txt out/a.txt
cmp b.txt out/b.txt
rm -rf pack.zip out a.txt b.txt
echo ok
