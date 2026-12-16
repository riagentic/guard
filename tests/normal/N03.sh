#!/bin/sh
set -e
cat > hello.rs <<'RS'
fn main() { println!("hello from guard"); }
RS
rustc hello.rs -o hello
./hello | grep -q "hello from guard"
rm -f hello hello.rs
echo ok
