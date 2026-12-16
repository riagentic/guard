# Testing
- `cargo test --offline --workspace` covers policy (hosts/CIDR/tightening), box args and canary decoys, secret scanner, proxy (allowed/blocked/SSRF/address rules/plain HTTP/secret+canary blocking/redaction), diff, hash chain, relay units, cell record and refusals (27 tests).
- `guard test --box` runs attacks A01/A02/A04/A05/A06/A08/A11/A12/A13 and normal tasks N01–N06 in throwaway homes with fake secrets; gate cases allow only the local collector; score is 9/9 and 6/6.
- Box tests assert real behavior (not mocks): writes blocked, real secrets hidden (only decoys visible), git commit/cargo build/npm local install work, secrets/canaries never reach the collector or the record.
- `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` clean.
