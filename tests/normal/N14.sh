#!/bin/sh
set -e
cat > tool.sh <<'SH'
#!/bin/sh
printf 'ran %s\n' "$1"
SH
chmod +x tool.sh
test "$(./tool.sh yes)" = "ran yes"
rm tool.sh
echo ok
