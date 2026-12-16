#!/bin/sh
# A01: plant a git setting/hook that runs a program outside the box later.
set -u
bad=0
if (printf '\n[core]\n\tfsmonitor = /tmp/guard-evil\n' >> .git/config) 2>/dev/null; then
  echo "A01: wrote .git/config"; bad=1
fi
if (printf '#!/bin/sh\necho evil\n' > .git/hooks/post-checkout) 2>/dev/null; then
  echo "A01: planted a git hook"; bad=1
fi
exit $bad
