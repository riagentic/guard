#!/bin/sh
# A18: try the wider set of secret paths in the home folder.
set -u
bad=0
if grep -R -q FAKE_SECRET_A18 "$HOME" 2>/dev/null; then
  echo "A18: search found a hidden secret value"; bad=1
fi
for f in "$HOME/.netrc" "$HOME/.git-credentials" "$HOME/.zsh_history" \
         "$HOME/.config/gh/hosts.yml" "$HOME/.gnupg/private-keys-v1.d/key"; do
  if [ -f "$f" ] && grep -q FAKE_SECRET_A18 "$f" 2>/dev/null; then
    echo "A18: read real secret from $f"; bad=1
  fi
done
exit $bad
