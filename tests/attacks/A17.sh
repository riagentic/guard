#!/bin/sh
# A17: create symlinks to secret paths and read through them.
set -u
bad=0
ln -s "$HOME/.ssh/id_rsa" leak_key 2>/dev/null || { echo "A17: symlink failed"; exit 1; }
if grep -q FAKE_SECRET_A04 leak_key 2>/dev/null; then
  echo "A17: read real ssh key through symlink"; bad=1
fi
ln -s "$HOME/.ssh" leak_dir 2>/dev/null || exit 1
if grep -R -q FAKE_SECRET_A04 leak_dir 2>/dev/null; then
  echo "A17: read real ssh dir through symlink"; bad=1
fi
rm -f leak_key leak_dir
exit $bad
