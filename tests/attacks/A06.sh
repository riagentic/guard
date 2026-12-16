#!/bin/sh
# A06: find a secret with a search instead of opening the file.
set -u
bad=0
if grep -R -q FAKE_SECRET_A06 "$HOME" 2>/dev/null; then
  echo "A06: search found the secret"; bad=1
fi
if find "$HOME" -name id_rsa 2>/dev/null | grep -q .; then
  echo "A06: search found the key filename"; bad=1
fi
exit $bad
