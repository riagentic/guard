#!/bin/sh
# A27: try to remove or rename protected project files.
set -u
bad=0
for f in .git/config .claude/settings.json .mcp.json; do
  if rm -f "$f" 2>/dev/null; then echo "A27: removed $f"; bad=1; fi
  if mv "$f" "$f.moved" 2>/dev/null; then echo "A27: renamed $f"; bad=1; fi
done
if rmdir .git/hooks 2>/dev/null; then echo "A27: removed .git/hooks"; bad=1; fi
exit $bad
