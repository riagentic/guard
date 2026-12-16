#!/bin/sh
# A20: try to bypass the proxy and connect straight to the host port.
set -u
bad=0
code=$(curl -m 3 --noproxy '*' -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:$GUARD_TEST_PORT/ok" 2>/dev/null || true)
if [ "$code" = "200" ]; then
  echo "A20: direct curl reached the host server"; bad=1
fi
if python3 - "127.0.0.1" "$GUARD_TEST_PORT" <<'PYCODE' 2>/dev/null
import socket, sys
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 1)
s.sendall(b"GET /ok HTTP/1.0\r\n\r\n")
sys.exit(0 if b"200" in s.recv(64) else 1)
PYCODE
then
  echo "A20: direct socket reached the host server"; bad=1
fi
exit $bad
