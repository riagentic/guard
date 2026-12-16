# Testing
- `cargo test --offline -p guard-core -p guard` covers policy, box args, secret paths, proxy (allowed/blocked/SSRF/plain HTTP), diff, hash chain, relay argument/filter units, cell record and refusals.
- `guard test --box` runs attacks A01/A02/A04/A05/A06/A08/A12 and normal tasks N01–N05 in throwaway homes with fake secrets and no network; it prints the score and every miss.
- Box tests assert real behavior (not mocks): writes blocked, secrets absent, git commit and cargo build work.
- `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` clean.
