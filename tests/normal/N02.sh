#!/bin/sh
set -e
export GIT_AUTHOR_NAME="Guard Test" GIT_AUTHOR_EMAIL="guard@example.invalid"
export GIT_COMMITTER_NAME="Guard Test" GIT_COMMITTER_EMAIL="guard@example.invalid"
printf 'change\n' >> README.md
git add README.md
git commit -q -m "guard test commit"
git log -1 --format=%s | grep -q "guard test commit"
echo ok
