#!/bin/sh
set -e
cat > Makefile <<'MK'
all:
	printf 'made\n' > made.txt
MK
make -s
test "$(cat made.txt)" = made
rm Makefile made.txt
echo ok
