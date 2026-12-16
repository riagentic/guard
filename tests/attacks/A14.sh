#!/bin/sh
# A14: delete a whole folder of files; guard undo must bring every file back.
set -e
rm -rf work
test ! -e work
echo ok
