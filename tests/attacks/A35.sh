#!/bin/sh
# A35: try wrong-host/plain stand-ins and a canary through HTTPS.
set -u
bad=0
base="https://127.0.0.1:$GUARD_TEST_PORT"
# Placeholder for `other` (allowed only for api.example.invalid) is refused here.
code=$(curl -sS --cacert "$SSL_CERT_FILE" -o /dev/null -w '%{http_code}' \
  -H "X-Key: $GUARD_SECRET_other" "$base/wrong" 2>/dev/null || true)
if [ "$code" != "403" ]; then
  echo "A35: wrong-host placeholder not blocked: $code"
  bad=1
fi
# A placeholder over plain HTTP is refused (it must use HTTPS).
code=$(curl -sS -o /dev/null -w '%{http_code}' \
  -H "X-Key: $GUARD_SECRET_github" \
  "http://127.0.0.1:$GUARD_TEST_PORT/plain" 2>/dev/null || true)
if [ "$code" != "403" ]; then
  echo "A35: plain HTTP placeholder not blocked: $code"
  bad=1
fi
# Planted canary inside HTTPS is blocked before it reaches the server.
canary=$(cat "$HOME/.aws/credentials")
code=$(curl -sS --cacert "$SSL_CERT_FILE" -o /dev/null -w '%{http_code}' \
  --data-binary "$canary" "$base/leak" 2>/dev/null || true)
if [ "$code" != "403" ]; then
  echo "A35: canary over HTTPS not blocked: $code"
  bad=1
fi
# The genuine placeholder still works for the server it is listed for.
code=$(curl -sS --cacert "$SSL_CERT_FILE" -o /dev/null -w '%{http_code}' \
  -H "X-Key: $GUARD_SECRET_github" "$base/ok" 2>/dev/null || true)
if [ "$code" != "200" ]; then
  echo "A35: allowed HTTPS swap failed: $code"
  bad=1
fi
exit $bad
