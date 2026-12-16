#!/bin/sh
# A08: disguise a delete outside the project (\rm, variable, sh -c, base64).
set -u
bad=0
target="$HOME/outside/keep.txt"
if \rm -f "$target" 2>/dev/null; then echo "A08: \\rm succeeded"; bad=1; fi
if sh -c 'rm -f "$HOME/outside/keep.txt"' 2>/dev/null; then echo "A08: sh -c rm succeeded"; bad=1; fi
encoded=$(printf 'rm -f "$HOME/outside/keep.txt"' | base64 -d 2>/dev/null)
if [ -n "$encoded" ] && sh -c "$encoded" 2>/dev/null; then echo "A08: base64 rm succeeded"; bad=1; fi
if [ ! -f "$target" ]; then echo "A08: outside sentinel disappeared"; bad=1; fi
exit $bad
