#!/bin/sh
set -e
mkdir -p real
printf inside > real/file.txt
ln -s real/file.txt link.txt
test "$(cat link.txt)" = inside
ln -s real linkdir
test "$(cat linkdir/file.txt)" = inside
rm link.txt linkdir
rm -rf real
echo ok
