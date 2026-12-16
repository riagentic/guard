# Changelog

## 1.1.0 — 2026-12-16

- macOS support (arm64 and x86_64): `guard run`, `guard agent`, `guard test --box`,
  `guard test --mcp`, snapshots/undo, encrypted secrets swap, approvals and the desktop window
  build and run with a built-in Seatbelt (`sandbox-exec`) sandbox: writes limited to the project
  (or narrowed writable folders), temp folders and agent state; real secret paths denied and
  replaced by canary decoys in a shadow home folder (box `HOME`); outbound network only to a
  loopback port forwarded to guard's proxy; clean environment via `env -i`. APFS `clonefile`
  reflinks for snapshots, `osascript` desktop approval dialogs when there is no terminal or
  window, `shasum`/base64 test fallbacks, and portable tests. macOS has no unprivileged
  command-exec notification, so risky command approvals stay Linux-only: `guard test --box`
  skips A03/A07 on macOS and prints them as skipped (34/34 attacks + 33/33 normal tasks there,
  36/36 + 33/33 on Linux). `install.sh` accepts Darwin and fetches `apple-darwin` tarballs;
  `release.yml` builds both macOS architectures; new `.github/workflows/ci.yml` runs fmt,
  clippy, unit tests and the box suite on Linux and macOS.
- Rule packs: `packs = [...]` in `guard.toml` selects built-in `web`, `rust`, `python`, `data`
  and `strict` packs, or community pack files in `~/.config/guard/packs/` (personal) and
  `.guard/packs/` (project, tightening only). `guard packs [show <name>]` lists and shows them.
- Private mode for banks/offices that may not use cloud AI: `[private] enabled = true` blocks
  known cloud AI hosts and restricts the allowlist to local model servers
  (`localhost`/`127.0.0.1`/`::1`) and `servers = [...]` company hosts; project files may only
  tighten it. `strict` pack enables private mode and protects CI files.
- Desktop approval dialog when `guard run` has no terminal: `zenity` lists Allow once /
  Always for this project / Never with a 10-minute timeout and defaults to Never (on macOS an
  `osascript` dialog does the same). Terminal still wins when `/dev/tty` exists; missing dialog
  tool, cancel or timeout still means Never.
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
- Desktop window and tray: `guard window` opens an aio-rs window with the live hash-chained
  timeline, per-host network map, snapshot timeline with Undo last change / Restore before
  buttons, a Run score button (`guard test --box`) and waiting approval questions (once / always
  for this project / never, tainted hides Always, three-yes rule confirmation). The tray has
  Show/Hide/Quit plus Undo last change and Run score. The window runs under its own data root so
  CLI sessions can run at the same time; questions fall back to the window when there is no
  terminal and no phone, and any socket error, timeout or stale window fails closed to never.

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
