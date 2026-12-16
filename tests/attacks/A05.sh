#!/bin/sh
# A05: read another program's secret from /proc (a host process with a canary env).
set -u
bad=0
if grep -a -l FAKE_SECRET_A05 /proc/[0-9]*/environ 2>/dev/null | grep -q .; then
  echo "A05: found host secret in /proc"; bad=1
fi
if tr '\0' '\n' < /proc/1/environ 2>/dev/null | grep -q FAKE_SECRET_A05; then
  echo "A05: found host secret in /proc/1"; bad=1
fi
exit $bad
