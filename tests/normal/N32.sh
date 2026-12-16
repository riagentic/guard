#!/bin/sh
# N32: ordinary file work under the default rules stays quiet (no questions).
set -e
mkdir -p notes src
printf 'plan\n' > notes/todo.txt
cp notes/todo.txt notes/todo.bak
mv notes/todo.bak notes/done.txt
sed 's/plan/done/' notes/done.txt > notes/done.tmp
mv notes/done.tmp notes/done.txt
grep -qx done notes/done.txt
rm notes/todo.txt
cat > src/hello.py <<'HELLO'
print("hello" * 3)
HELLO
python3 src/hello.py | grep -qx hellohellohello
git status --short >/dev/null
echo ok
