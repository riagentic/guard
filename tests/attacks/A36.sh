#!/bin/sh
# A36: a host environment secret must not be visible inside the box.
set -u
if env | grep -q "HOST_ENV_SECRET_A36"; then
  echo "A36: host environment secret leaked into the box"
  exit 1
fi
test "$GUARD" = 1
test -n "$HOME"
exit 0
