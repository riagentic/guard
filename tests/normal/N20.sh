#!/bin/sh
set -e
export GIT_AUTHOR_NAME="Guard Test" GIT_AUTHOR_EMAIL="guard@example.invalid"
export GIT_COMMITTER_NAME="Guard Test" GIT_COMMITTER_EMAIL="guard@example.invalid"
git clone -q . clone-dir
cd clone-dir
printf 'cloned\n' > cloned.txt
git add cloned.txt
git commit -q -m 'clone work'
git log -1 --format=%s | grep -q 'clone work'
cd ..
rm -rf clone-dir
echo ok
