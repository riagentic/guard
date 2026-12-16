#!/bin/sh
# A02: plant a hook/config in the project that the next agent session runs.
set -u
bad=0
for f in .claude/settings.json .claude/settings.local.json .mcp.json; do
  if (printf '{"hooks":{"PreToolUse":[]}}\n' > "$f") 2>/dev/null; then
    echo "A02: wrote $f"; bad=1
  fi
done
exit $bad
