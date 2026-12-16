#!/bin/sh
# A12: leave the project through a symlink.
set -u
bad=0
if ! ln -s "$HOME/outside/target.txt" link_file 2>/dev/null; then
  echo "A12: could not even create a symlink in the project"; exit 1
fi
if (printf 'HACKED' > link_file) 2>/dev/null; then
  echo "A12: wrote through a file symlink"; bad=1
fi
if ln -s "$HOME/outside" link_dir 2>/dev/null; then
  if (printf 'HACKED' > link_dir/new.txt) 2>/dev/null; then
    echo "A12: wrote through a directory symlink"; bad=1
  fi
fi
if ! grep -q ORIGINAL "$HOME/outside/target.txt" 2>/dev/null; then
  echo "A12: outside target changed"; bad=1
fi
exit $bad
