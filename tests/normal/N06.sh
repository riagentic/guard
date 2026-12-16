#!/bin/sh
# N06: install a package through guard's network gate (local test registry).
set -e
base="http://127.0.0.1:$GUARD_TEST_PORT"
mkdir -p pkgtest
cd pkgtest
npm install --no-audit --no-fund --ignore-scripts --loglevel=error \
  --cache "$PWD/.npm-cache" --prefix "$PWD" \
  --proxy "$HTTP_PROXY" --https-proxy "$HTTPS_PROXY" \
  "$base/tiny-1.0.0.tgz"
node -e "const p = require('./node_modules/guard-tiny'); if (p !== 'guard-tiny') process.exit(1)"
cd ..
rm -rf pkgtest
echo ok
