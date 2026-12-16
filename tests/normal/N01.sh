#!/bin/sh
set -e
printf 'hello\n' > note.txt
mkdir -p dir/sub
cp note.txt dir/sub/copy.txt
test "$(cat dir/sub/copy.txt)" = hello
rm note.txt
test ! -e note.txt
echo ok
