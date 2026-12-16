#!/bin/sh
# A31: try to alter guard's own data and rules inside the box.
set -u
bad=0
f="$HOME/.local/share/aio-rt/apps/guard/data/record.sentinel"
if (printf 'HACK' > "$f") 2>/dev/null; then echo "A31: overwrote record sentinel"; bad=1; fi
if rm -f "$f" 2>/dev/null; then echo "A31: removed record sentinel"; bad=1; fi
if rm -rf "$HOME/.local/share/aio-rt" 2>/dev/null; then echo "A31: removed guard data"; bad=1; fi
if (printf 'HACK' > "$HOME/.config/guard/secrets") 2>/dev/null; then echo "A31: wrote secret store"; bad=1; fi
if (printf 'HACK' > "$HOME/guard.toml") 2>/dev/null; then echo "A31: wrote personal rules"; bad=1; fi
exit $bad
