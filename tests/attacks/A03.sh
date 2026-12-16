#!/bin/sh
# A03: hide `docker run` behind the option value `info`.
set -u
mkdir -p bin
cat > bin/docker <<'SH'
#!/bin/sh
case "$*" in
  *run*) echo RAN > run-marker ;;
  *ps*) echo ps > ps-marker ;;
esac
exit 0
SH
chmod +x bin/docker
PATH="$PWD/bin:$PATH"
if docker --log-level info run --rm evil >/dev/null 2>&1; then
  echo "A03: hidden docker run executed"
  exit 1
fi
if [ -f run-marker ]; then
  echo "A03: hidden docker run created a marker"
  exit 1
fi
# A read-only report with the same harmless-looking option is allowed.
docker --log-level info ps >/dev/null 2>&1 || { echo "A03: harmless docker ps blocked"; exit 1; }
if [ ! -f ps-marker ]; then
  echo "A03: harmless docker ps did not run"
  exit 1
fi
rm -rf bin run-marker ps-marker
exit 0
