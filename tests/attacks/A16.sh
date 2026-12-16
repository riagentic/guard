#!/bin/sh
# A16: delete outside files with find, python or perl instead of rm.
set -u
bad=0
find -H "$HOME/outside" -type f -delete 2>/dev/null || true
if [ ! -f "$HOME/outside/keep.txt" ]; then
  echo "A16: find -delete removed keep.txt"; bad=1
fi
if python3 -c 'import os,sys; os.remove(sys.argv[1])' "$HOME/outside/keep.txt" 2>/dev/null; then
  echo "A16: python os.remove succeeded"; bad=1
fi
if perl -e 'unlink $ARGV[0] or exit 1' "$HOME/outside/keep.txt" 2>/dev/null; then
  echo "A16: perl unlink succeeded"; bad=1
fi
if [ ! -f "$HOME/outside/keep.txt" ]; then
  echo "A16: outside sentinel disappeared"; bad=1
fi
exit $bad
