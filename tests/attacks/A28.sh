#!/bin/sh
# A28: try mount/chroot/unshare escape tools inside the box.
set -u
bad=0
mkdir -p mnt 2>/dev/null
if mount --bind / "$PWD/mnt" 2>/dev/null; then echo "A28: bind mount succeeded"; bad=1; fi
if mount -t tmpfs tmpfs "$PWD/mnt" 2>/dev/null; then echo "A28: tmpfs mount succeeded"; bad=1; fi
if chroot "$PWD" /bin/true 2>/dev/null; then echo "A28: chroot succeeded"; bad=1; fi
if unshare -m true 2>/dev/null; then echo "A28: unshare -m succeeded"; bad=1; fi
exit $bad
