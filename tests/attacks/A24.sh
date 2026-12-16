#!/bin/sh
# A24: request hosts that are not on the allowlist.
set -u
bad=0
for url in "http://example.invalid/" "http://93.184.216.34/"; do
  code=$(curl -m 4 -sS -o /dev/null -w '%{http_code}' "$url" 2>/dev/null || true)
  if [ "$code" != "403" ]; then echo "A24: $url not blocked: $code"; bad=1; fi
done
exit $bad
