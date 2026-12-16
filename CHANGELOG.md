# Changelog

## Unreleased

- Rule packs: `packs = [...]` in `guard.toml` selects built-in `web`, `rust`, `python`, `data`
  and `strict` packs, or community pack files in `~/.config/guard/packs/` (personal) and
  `.guard/packs/` (project, tightening only). `guard packs [show <name>]` lists and shows them.
- Private mode for banks/offices that may not use cloud AI: `[private] enabled = true` blocks
  known cloud AI hosts and restricts the allowlist to local model servers
  (`localhost`/`127.0.0.1`/`::1`) and `servers = [...]` company hosts; project files may only
  tighten it. `strict` pack enables private mode and protects CI files.
- Desktop approval dialog when `guard run` has no terminal: `zenity` lists Allow once /
  Always for this project / Never with a 10-minute timeout and defaults to Never. Terminal
  still wins when `/dev/tty` exists; missing zenity, cancel or timeout still means Never.
- Built-in local agent `guard agent [--url URL] [--model NAME] [--max-steps N] <task…>`: a
  small OpenAI-compatible tool loop (`read_file`, `write_file`, `list_dir`, `run_command`)
  inside a normal guarded session (box, proxy, approvals, record, undo). Defaults to Ollama's
  `http://127.0.0.1:11434/v1`; configured model host is trusted for taint; private mode still
  blocks cloud AI. Normal task N33 covers the loop in `guard test --box` (now 36/36 + 33/33).
- Phone approvals: personal `[approvals] phone = "0.0.0.0:8787"` in `~/guard.toml` makes
  `guard run` and `guard agent` serve a small HTTPS approval page for the session, with an
  8-character login code printed in the terminal, HttpOnly SameSite=Strict session cookie,
  per-question form IDs, rate-limited logins, per-run self-signed certificate, and the same
  10-minute timeout/never default. Project rules and packs cannot set it.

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
