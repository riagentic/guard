# Changelog

## 1.0.0 — 2026-12-16

First release.

- Boxed `guard run -- <agent>` on Linux: project-only writes, hidden secret places with canary
  decoys, protected run-later files, Landlock/seccomp/rlimits, clean environment, empty network
  namespace and an HTTP/CONNECT gate with address/CIDR rules, secret scanning and canaries.
- Encrypted secret store and secret swap for listed HTTPS hosts with a per-session CA trusted
  only inside the box.
- Snapshots, `guard undo`, `guard history` and `guard restore`.
- Approval questions (once / always for this project / never, exact rules, 10-minute timeout,
  three-yes confirmation), taint after outside text, risky-command approvals and MCP checks with
  `guard test --mcp`.
- Hash-chained record (`guard log [--json]`) and `guard test [--box]` with 36 attacks and 32
  normal tasks.
- One-line installer, static landing page and one-minute demo video.
