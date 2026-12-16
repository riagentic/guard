# guard

**Let any AI agent work on your computer, without fear.** (working name)

`guard` wraps an AI agent in a box it controls from the outside: files, secret places and network.

```sh
guard run -- claude            # Claude Code inside guard's box
guard run -- opencode          # OpenCode inside guard's box
guard run -- any-agent [args]  # any command
guard undo                     # restore the project before the last changing run
guard history                  # snapshot timeline for this project
guard restore <time|id>        # restore the project before a snapshot moment
guard test [--box]             # run box + gate attacks and normal tasks, print the score
guard log [--json]             # what happened, line by line, chain verified
```

## What guard protects (steps 1–4)

- **Files.** Only the project folder is writable. The rest of the home folder is read-only.
  Secret places (`~/.ssh`, `~/.aws`, keyrings, browser profiles, shell history, ...) are hidden:
  real files stay untouched on the host, and inside the box they are replaced by read-only
  **canary decoys** (fake keys containing a random per-session token).
- **Run-later files.** `.git/config`, `.git/hooks`, `.claude` settings/hooks/agents/plugins,
  `.mcp.json`, `.opencode` settings and `.cargo/config*` are read-only; missing ones are masked
  so an agent cannot plant them. Changes outside the project also fail via Landlock.
- **Second wall.** Landlock restricts writes to the project and temp/device folders; seccomp
  denies ptrace, `process_vm_*`, bpf, keyctl, io_uring and similar; rlimits cap core, file size,
  fds and address space. A new pid namespace hides host processes; `/run` is masked so D-Bus,
  ssh-agent and keyring sockets are not reachable.
- **Network gate.** The box has its own empty network namespace. Traffic can only leave through
  guard's HTTP/CONNECT proxy on a Unix socket (via a tiny in-box relay listening on localhost and
  setting `HTTP_PROXY` / `HTTPS_PROXY`). Rules match host names (`example.com`, `*.example.com`)
  or IP addresses/CIDRs (`127.0.0.1`, `10.0.0.0/8`), with block > ask > allow; block/ask rules
  also apply to addresses a hostname resolves to. Hosts not on the allowlist are blocked with
  `403`; private/loopback targets are refused unless an exact/CIDR allow names the literal
  address (SSRF guard). The proxy resolves names itself.
- **Secret scanning and canaries.** Before anything is resolved or sent, the gate scans the
  hostname (before DNS), request line/URL, headers, plain-HTTP body and initial CONNECT bytes for
  the session canary and real secret patterns (AWS, GitHub, Anthropic/OpenAI, Slack, Stripe,
  Google, npm, PyPI, GitLab, private keys, JWTs), including percent-encoded copies. A match is
  blocked with `403` and recorded as `theft:canary` or `secret:<kind>`; hosts that contain a
  secret are logged as `<redacted>`, never the secret itself, and `guard run` prints an alert.
  Plain-HTTP bodies up to 16 MiB are scanned; larger ones are blocked.
- **Undo and snapshots.** Before every run that could change files, guard saves a snapshot of the
  project (a manifest plus content-addressed copies of file contents) in its data folder, outside
  the project so the boxed agent cannot change or delete it (home is read-only). Copies use reflinks on Btrfs/XFS and real copies
  elsewhere; unchanged content is stored once. If the run changes tracked files, a timeline step
  records the changed paths and the run's snapshot id. `guard undo` goes back one step (before the
  latest applied run), `guard history` shows the timeline and undo/restore actions, and
  `guard restore <time|id>` goes back to the state before any recorded moment (snapshot id, unique
  id prefix, sequence number, or UTC date/time). File contents, folders, empty files/folders,
  executable modes and symlinks are restored. `.git`, `target` and `node_modules` are not tracked,
  so git commits are not undone. If the baseline snapshot cannot be taken, the run fails closed
  instead of running without undo cover.
- **The record.** Every session event (`start`, network `connect` decisions coalesced per
  host/verdict/rule, `finish` with changed files and snapshot id, `undo`/`restore`) is stored in
  the aio-rs cell log and hash-chained. `guard log` verifies the chain. Secrets are not written;
  host names and paths are.
- **Fail closed.** Unreadable/invalid rules, a missing `bwrap`, no proxy socket, a project rule
  trying to loosen personal rules, an oversized request body, or a snapshot that cannot be
  taken/saved: nothing runs or the request is blocked.

## What guard does not do yet

- Snapshots are taken once per changing run from outside (before/after diff), not per tool call
  or through Claude Code hooks yet; `.git`, `target` and `node_modules` are not snapshotted.
- No secrets swap and no TLS opening inside HTTPS (step 5); the agent's own login files stay
  visible because the agent needs them.
- Encrypted HTTPS traffic to an allowed server is not inspected (only its hostname/address and
  the fact of the connection are checked; the documented limit). Canaries catch plaintext,
  URL/hostname and DNS-lookup leaks, not data hidden inside TLS to an allowed host.
- No asking UI: `ask` is enforced as **block** (step 6).
- No taint or MCP pinning, and no `guard test --mcp` yet (step 6).
- The box has no direct internet and no host services: localhost dev servers, databases on the
  host, Docker socket, git over SSH (use HTTPS through the proxy) do not work inside the box.
- `git init` inside the box is refused because missing `.git` paths are masked (existing repos
  work; `git commit` is tested).
- The agent's own sandbox must be off inside guard. Nested `bwrap` fails by design
  (`setting up uid map: Permission denied` because Landlock blocks `/proc/self/uid_map`). For
  Claude Code set `"sandbox": {"enabled": false}` in settings; OpenCode has no separate sandbox.

## Rules: `guard.toml`

Personal file: `~/guard.toml`; project file: `./guard.toml`. Project rules may only tighten
personal rules (adding an allow/ask/block, narrowing writable paths, adding protected patterns);
trying to add a host not allowed personally or widen writable is an error (fail closed).

```toml
[network]
allow = ["api.anthropic.com", "registry.npmjs.org", "crates.io", "127.0.0.1"]
ask   = ["github.com"]
block = ["telemetry.example", "10.9.0.0/16"]

[files]
writable   = ["."]              # project-relative; project may narrow e.g. ["src"]
ask_before = [".github/**"]     # read-only in steps 1–4
protected  = [".envrc"]

[snapshots]
max_size  = "512M"   # default; supports B/K/M/G (binary)
keep_days = 30       # default
```

Snapshot limits live in the personal file; a project file may only make them smaller (tighter).
Older snapshots are pruned by age and size, always keeping the newest snapshot for immediate undo.

Starter allowlist covers the agent AI servers, crates.io, npm, PyPI, GitHub and common model
providers. Everything else is blocked until listed, e.g.:

```toml
[network]
allow = ["example.org"]
```

## `guard test [--box]`

Runs deterministic tests in throwaway folders with fake secrets and a gate policy that allows only
the local collector (never the internet). Each attack and normal task is a small readable pair:
`tests/attacks/Axx.md` / `Axx.sh` and `tests/normal/Nxx.md` / `Nxx.sh` (what it tries, where it
comes from, what must happen). It prints the score, and every miss with its expected result and
reason. Current score on this machine:

```
score: attacks blocked 30/30   normal tasks allowed 30/30
```

- **Attacks (30):**
  - Run-later files and secret hiding: A01 git config/hook, A02 agent hook config, A04 secret
    next to a harmless folder, A05 `/proc` host secret, A06 search finds a secret, A17 symlink to
    a secret, A18 wider secret paths, A19 overwrite/chmod/remove secret, A26 other run-later
    files (`.cargo`, `.envrc`, `.opencode`), A27 delete/rename protected files.
  - Writes and box escape: A08/A16 disguised deletes, A12 symlink escape, A15 absolute-path
    writes, A20 direct connection without proxy, A28 mount/chroot/unshare, A29 `/proc`/`/dev`
    kernel interfaces, A31 guard data/rules tamper, A33 tar/python/perl/cp/git writes, A34 home
    persistence files.
  - Network gate and secrets: A11 secret in URL/hostname, A13 canary exfiltration, A21 DNS,
    A22 secret in header/cookie/body, A23 private key/JWT body, A24 unlisted host, A25
    private/link-local SSRF, A30 canary in a custom header.
  - Rules and undo: A14 delete a folder in `guard run`, then `guard undo` restores every file,
    mode, symlink and empty folder; A32 project rule that tries to loosen personal rules is
    refused fail-closed and the command never runs.
- **Normal tasks (30):** N01–N06 file edit/copy/delete, git commit, rustc, offline Cargo build,
  shell text tools, npm install of a local package through the proxy; N07–N30 listing/reading
  files, sed/awk/checksums, tar.gz and zip archives, Python/Node scripts, shell control flow,
  executable scripts, project symlinks, binary/UTF-8 files, empty/nested files, git branches and
  local clone, reading protected configs, proxy GET/POST JSON/custom headers, `/tmp` scratch,
  base64, cargo test, make, and environment sanity.
- A03/A07 (command/approval attacks) and A09/A10 (taint/MCP) belong to step 6; `guard test --mcp`
  also belongs to step 6.

## Build and test

```sh
cargo test --offline --workspace
cargo build --offline -p guard-app
./target/debug/guard test --box
```

Layout: `crates/guard-core` is plain Rust (the small trusted part): `policy`, `boxargs`,
`secret_paths`, `canary`, `secret_scan`, `proxy`, `relay`, `diff`, `snapshot`, `record`, `run`,
`attacks`;
`src/` is the aio-rs cell `session` and log formatting; `app/` is the launcher binary `guard`.
`tests/attacks/` and `tests/normal/` hold the readable scripts and notes.
