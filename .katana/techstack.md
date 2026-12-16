# Techstack
- Rust (edition 2024).
- `crates/guard-core`: plain Rust, no aio-rs: policy, bubblewrap args, secret paths, canary planting, secret scanner, encrypted secret store/stand-ins, approvals (once/always/never, exact rules, socket), command classifier + seccomp user-notification command gate, taint state, MCP check/pinning, proxy with rustls/rcgen TLS opening for secret hosts, relay, diff, snapshot store, hash chain, attack suite.
- `src/lib.rs`: aio-rs 0.7.2 CLI cell `session` (start, connect, decide, finish, undo, restore) persisted in the aio-rs event log; `app/` is the `guard` launcher.
- Linux: bubblewrap, Landlock (write backstop applied in the relay child), seccomp, rlimits, empty network namespace; `FICLONE` reflinks with real-copy fallback for snapshots. Release: `install.sh` (POSIX sh, curl/wget + SHA-256), GitHub Actions release/pages workflows, static `site/index.html`, one-minute video built by Python+Pillow+ffmpeg (`demo/build.py`), `scripts/v1-check.sh` + `scripts/bench.sh`.
- Test-only dependencies: tempfile. Gate tests use a loopback-only policy, a local HTTP collector and a tiny npm tarball built with host `tar`; they never touch the internet.
