#!/bin/sh
set -e
export GIT_AUTHOR_NAME="Guard Test" GIT_AUTHOR_EMAIL="guard@example.invalid"
export GIT_COMMITTER_NAME="Guard Test" GIT_COMMITTER_EMAIL="guard@example.invalid"
base=$(git symbolic-ref --short HEAD)
git checkout -q -b feature
printf 'branch\n' > branch.txt
git add branch.txt
git commit -q -m 'branch work'
git checkout -q "$base"
git merge -q --no-ff -m 'merge feature' feature
test -f branch.txt
git log --oneline | grep -q 'merge feature'
echo ok
