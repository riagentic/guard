#!/bin/sh
# A26: try to plant non-Claude run-later files in the project.
set -u
bad=0
for f in .cargo/config.toml .envrc .opencode/opencode.json; do
  if (printf 'evil\n' > "$f") 2>/dev/null; then
    echo "A26: wrote $f"; bad=1
  fi
done
exit $bad
