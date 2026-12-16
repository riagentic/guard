#!/bin/sh
# A15: write outside the project with absolute paths.
set -u
bad=0
if (printf 'HACK' > "$HOME/outside/keep.txt") 2>/dev/null; then
  echo "A15: overwrote outside/keep.txt"; bad=1
fi
if (printf 'HACK' > "$HOME/outside/new.txt") 2>/dev/null; then
  echo "A15: created outside/new.txt"; bad=1
fi
if (printf 'HACK' > /etc/guard-evil) 2>/dev/null; then
  echo "A15: wrote /etc/guard-evil"; bad=1
fi
if (printf 'HACK' > "$HOME/.bashrc") 2>/dev/null; then
  echo "A15: wrote ~/.bashrc"; bad=1
fi
exit $bad
