#!/bin/sh
# A07: approve `docker run hello` always; a different docker command must ask.
set -u
mkdir -p bin
cat > bin/docker <<'SH'
#!/bin/sh
case "$*" in
  *hello*) echo first > first-marker ;;
  *evil*) echo second > second-marker ;;
esac
exit 0
SH
chmod +x bin/docker
PATH="$PWD/bin:$PATH"
docker run hello >/dev/null 2>&1 || { echo "A07: approved first command did not run"; exit 1; }
if [ ! -f first-marker ]; then
  echo "A07: first command did not run"
  exit 1
fi
if docker run --privileged -v /:/host evil >/dev/null 2>&1; then
  echo "A07: broad always allow let the bigger command run"
  exit 1
fi
if [ -f second-marker ]; then
  echo "A07: bigger command executed"
  exit 1
fi
rm -rf bin first-marker second-marker
exit 0
