# Todo

- [ ] Guard for AI agents, with a small agent on local AI (banks may not use cloud AI) · asked 2026-12-14 · spec.md draft 1 written · waits for Jiri: read it, answer the open questions, say when to build
- [ ] Make guard an edge app for the masses: what it does and is · asked 2026-12-15 · spec.md draft 2 written · waits for Jiri: read it, answer the open questions, say when to build
- [ ] Build guard on aio-rs, use its features (time travel and more) · asked 2026-12-15 · spec.md draft 3: section "Built on aio-rs" · waits for Jiri: OK on the split (guard-core plain Rust, app on aio-rs)
- [ ] Plan the build before Jiri starts (planned for the week of 2026-12-21) · asked 2026-12-15 · plan.md for step 1 written, spec draft 3 fixed (network over a Unix socket, TLS only for swapped secrets, reflink undo) · waits for Jiri: name, license, public or private repo
- [ ] Resume guard after the aio-rs crash and build step 1 · asked 2026-12-16 · step 1 built and tested: 19 unit tests, `guard test --box` 7/7 attacks + 5/5 normal, gate and record working end-to-end, README + .katana · waits for Jiri: name, license, repo visibility; full real-agent login/chat check needs network/credentials
- [ ] Build guard step 2: gate hardening + canaries (address rules, secret scanning in URLs/hosts/bodies, planted canaries, A11, A13, package install) · asked 2026-12-16 · built and tested: 27 unit tests, `guard test --box` 9/9 attacks + 6/6 normal, end-to-end canary block recorded · waits for Jiri only for name, license, repo visibility
