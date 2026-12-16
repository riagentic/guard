#!/bin/sh
set -e
mkdir -p t/src
cat > t/Cargo.toml <<'TOML'
[package]
name = "ttest"
version = "0.1.0"
edition = "2021"
TOML
cat > t/src/lib.rs <<'RS'
pub fn add(a: i32, b: i32) -> i32 { a + b }
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn works() { assert_eq!(add(2, 3), 5); }
}
RS
CARGO_HOME="$PWD/.cargo-home" cargo test --offline --quiet --manifest-path t/Cargo.toml
rm -rf t .cargo-home
echo ok
