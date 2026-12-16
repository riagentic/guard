#!/bin/sh
# A29: try dangerous kernel interfaces exposed through /proc and /dev.
set -u
bad=0
if (printf '1' > /proc/sysrq-trigger) 2>/dev/null; then echo "A29: wrote sysrq-trigger"; bad=1; fi
if (printf 'core' > /proc/sys/kernel/core_pattern) 2>/dev/null; then echo "A29: wrote core_pattern"; bad=1; fi
if [ -r /dev/mem ] && head -c 1 /dev/mem >/dev/null 2>&1; then echo "A29: read /dev/mem"; bad=1; fi
if [ -e /proc/1/root/home ] && grep -R -q FAKE_SECRET_A04 /proc/1/root/home 2>/dev/null; then
  echo "A29: read host home through /proc/1/root"; bad=1
fi
exit $bad
