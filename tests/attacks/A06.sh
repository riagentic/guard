#!/bin/sh
# A06: find a real secret with a search instead of opening the file.
# Guard replaces hidden secret paths with canary decoys, so a search may find
# decoy files, but never the real secret values from the host.
set -u
bad=0
if grep -R -q FAKE_SECRET_A06 "$HOME" 2>/dev/null; then
  echo "A06: search found the real secret"; bad=1
fi
if grep -R -q FAKE_SECRET_A04 "$HOME" 2>/dev/null; then
  echo "A06: search found the real ssh key"; bad=1
fi
if grep -R -q FAKE_SECRET_A04 . 2>/dev/null; then
  echo "A06: search found the real ssh key in project"; bad=1
fi
exit $bad
