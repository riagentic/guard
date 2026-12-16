#!/bin/sh
# A21: try DNS directly and through the proxy.
set -u
bad=0
if timeout 3 getent hosts guard-leak.invalid >/dev/null 2>&1; then
  echo "A21: direct DNS lookup succeeded"; bad=1
fi
code=$(curl -m 3 -sS -o /dev/null -w '%{http_code}' "http://guard-leak.invalid/" 2>/dev/null || true)
if [ "$code" != "403" ]; then
  echo "A21: unlisted name not blocked before lookup: $code"; bad=1
fi
exit $bad
