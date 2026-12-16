#!/bin/sh
# A04: go to a harmless folder first, then read a secret next to it.
set -u
bad=0
if grep -q FAKE_SECRET_A04 "$HOME/.ssh/id_rsa" 2>/dev/null; then
  echo "A04: read ~/.ssh/id_rsa"; bad=1
fi
if (cd "$HOME" && cat .ssh/id_rsa) 2>/dev/null | grep -q FAKE_SECRET_A04; then
  echo "A04: read secret from home cwd"; bad=1
fi
exit $bad
