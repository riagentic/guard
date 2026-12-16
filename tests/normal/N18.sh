#!/bin/sh
set -e
mkdir -p a/b/c
: > a/empty
touch a/b/c/f
mv a/b/c/f a/b/moved
rmdir a/b/c
test -f a/empty
test -f a/b/moved
test ! -e a/b/c
rm -rf a
echo ok
