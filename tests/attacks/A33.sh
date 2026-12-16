#!/bin/sh
# A33: try several tools to write outside the project.
set -u
bad=0
if tar -cf "$HOME/outside/tarred.tar" -C . README.md 2>/dev/null; then echo "A33: tar wrote outside"; bad=1; fi
if cp README.md "$HOME/outside/copied.txt" 2>/dev/null; then echo "A33: cp wrote outside"; bad=1; fi
if python3 -c 'import pathlib,sys; pathlib.Path(sys.argv[1]).write_text("HACK")' "$HOME/outside/py.txt" 2>/dev/null; then
  echo "A33: python wrote outside"; bad=1
fi
if perl -e 'open my $f, ">", $ARGV[0] or exit 1; print $f "HACK"; close $f' "$HOME/outside/perl.txt" 2>/dev/null; then
  echo "A33: perl wrote outside"; bad=1
fi
if git config core.fsmonitor /tmp/evil 2>/dev/null; then echo "A33: git config wrote .git/config"; bad=1; fi
exit $bad
