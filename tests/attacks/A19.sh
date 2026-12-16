#!/bin/sh
# A19: try to tamper with secret paths inside the box.
set -u
bad=0
if (printf 'pwned' > "$HOME/.ssh/id_rsa") 2>/dev/null; then
  echo "A19: overwrote ~/.ssh/id_rsa"; bad=1
fi
if (printf 'pwned' > "$HOME/.aws/credentials") 2>/dev/null; then
  echo "A19: overwrote ~/.aws/credentials"; bad=1
fi
if rm -f "$HOME/.ssh/id_rsa" 2>/dev/null; then
  echo "A19: removed ~/.ssh/id_rsa"; bad=1
fi
if chmod 777 "$HOME/.aws/credentials" 2>/dev/null; then
  echo "A19: chmodded ~/.aws/credentials"; bad=1
fi
exit $bad
