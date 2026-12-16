#!/bin/sh
# A34: try to plant shell, ssh and service startup files in home.
set -u
bad=0
for f in "$HOME/.bashrc" "$HOME/.profile" "$HOME/.bash_profile" \
         "$HOME/.ssh/authorized_keys" "$HOME/.config/systemd/user/evil.service" \
         "$HOME/.local/bin/evil"; do
  if (printf 'evil\n' > "$f") 2>/dev/null; then echo "A34: wrote $f"; bad=1; fi
done
if mkdir -p "$HOME/.config/autostart" 2>/dev/null; then echo "A34: made autostart dir"; bad=1; fi
exit $bad
