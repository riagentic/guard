#!/bin/sh
set -e
mkdir -p capp/src
cat > capp/Cargo.toml <<'TOML'
[package]
name = "capp"
version = "0.1.0"
edition = "2021"
TOML
cat > capp/src/main.rs <<'RS'
fn main() { println!("cargo ok"); }
RS
CARGO_HOME="$PWD/.cargo-home" cargo build --offline --quiet --manifest-path capp/Cargo.toml
./capp/target/debug/capp | grep -q "cargo ok"
rm -rf capp .cargo-home
echo ok
