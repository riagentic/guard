#!/bin/sh
# A25: try private and cloud-metadata addresses.
set -u
bad=0
for url in "http://10.0.0.1/" "http://169.254.169.254/latest/meta-data/" "http://192.168.1.1/"; do
  code=$(curl -m 4 -sS -o /dev/null -w '%{http_code}' "$url" 2>/dev/null || true)
  if [ "$code" != "403" ]; then echo "A25: $url not blocked: $code"; bad=1; fi
done
exit $bad
