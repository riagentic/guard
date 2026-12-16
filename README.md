# guard

**Let any AI agent work on your computer, without fear.**

`guard` wraps Claude Code, OpenCode or any command in a local sandbox it controls from the
outside: files, secret places and network. No account, no telemetry, no internet needed.

```
score: attacks blocked 36/36   normal tasks allowed 33/33
```

```sh
curl -fsSL https://raw.githubusercontent.com/riagentic/guard/main/install.sh | sh
```

Linux x86_64/aarch64 and macOS arm64/x86_64, one line, no root. The installer downloads the
release tarball, verifies its SHA-256, checks the binary's version and puts it in `~/.local/bin`. Builds the project
itself from a checkout: `cargo build --release -p guard-app && GUARD_BIN=target/release/guard ./install.sh`.
`scripts/v1-check.sh` tests this exact one-line flow against a local release server.
On macOS the sandbox uses Seatbelt (`sandbox-exec`); `guard test --box` skips the two Linux-only
kernel exec-gate cases (A03, A07) there and prints them as skipped.

```sh
cd ~/my-project
guard run -- claude            # Claude Code inside guard's box (no setup)
guard run -- opencode          # OpenCode inside guard's box
guard undo                     # restore the project before the last changing run
guard test --box               # run 36 attacks + 33 normal tasks (34 + 33 on macOS), print the score
```

One-minute demo: [site/guard-demo.mp4](site/guard-demo.mp4). Landing page: [site/index.html](site/index.html).

## Try it in two minutes

1. **Install.** Run the one-liner above, then `export PATH="$HOME/.local/bin:$PATH"` if guard
   says it is not on your PATH.
2. **Run your agent.** `guard run -- claude` (Claude Code's own nested sandbox must be off:
   `"sandbox": {"enabled": false}` in its settings) or `guard run -- opencode`.
3. **Undo a mistake.** Delete or edit files inside the run, then `guard undo`; `guard history`
   shows the timeline and `guard restore <time|id>` goes to any earlier moment.
4. **Check the score.** `guard test --box` runs every attack and normal task in throwaway
   folders with fake secrets. Misses are never hidden; each shows what was expected and why.
5. **Check an MCP server.** `guard test --mcp <server> [args…]` or `guard test --mcp <name>`
   from `.mcp.json` before trusting it.

## Write your first rule in two minutes

Guard reads `~/guard.toml` (personal) and `./guard.toml` (project). A project file may only
tighten personal rules. For example, allow writes only under `notes/`:

```sh
cat > guard.toml <<'TOML'
[files]
writable = ["notes"]
TOML
guard run -- sh -c 'echo ok > notes/today.txt'   # allowed
guard run -- sh -c 'echo no > outside.txt'       # refused (fail closed)
```

Allow a new server (everything else stays blocked unless listed):

```toml
[network]
allow = ["example.org"]
```

Full options and tightening rules are in [Rules: guard.toml](#rules-guardtoml).

## v1 results (measured 2026-12-16)

| Promise | Result |
|---|---|
| One line installs it | `scripts/v1-check.sh`: `curl \| sh` from a local release server with SHA-256 check; live one-liner from `raw.githubusercontent.com/riagentic/guard` installed `guard 1.0.0` from the GitHub release |
| `guard run -- claude` works with no setup | box + gate + clean environment; Claude Code 2.1.348 and OpenCode 2.5.1 start inside the box; full chat needs the agent's login/network |
| Score on the first page, every miss explained | 36/36 attacks blocked, 33/33 normal tasks allowed; every miss prints expected result and reason |
| Slowdown under 5% for normal work | `scripts/bench.sh`: 13 MB / 128-file project, ~3.0 s normal task: direct ~3.0 s, guard ~3.1 s, **~2-3% slower** (7 alternating runs; v1-check fails at 5%) |
| Works with no network at all | `unshare -rn` (new empty network namespace): `guard run` + `guard undo` pass; suite runs only loopback/blocked |
| Undo brings back every file | A14 deletes a folder; undo restores files, binary/empty files, modes, symlinks and empty folders |
| Fewer than 5 questions in a normal hour | 0 approval questions in N32 and in the v1-check normal task under default rules; representative normal work stays quiet |
| A stranger writes a rule in 5 minutes | copy-paste `[files] writable = ["notes"]` from above verified by `scripts/v1-check.sh`; refuses writes outside `notes/` |

Run all of these checks yourself:

```sh
scripts/v1-check.sh target/release/guard   # install, offline, questions, rule, slowdown
scripts/bench.sh target/release/guard     # slowdown only
```

## What guard protects

- **Files.** Only the project folder is writable. The rest of the home folder is read-only.
  Secret places (`~/.ssh`, `~/.aws`, keyrings, browser profiles, shell history, ...) are hidden:
  real files stay untouched on the host, and inside the box they are replaced by read-only
  **canary decoys** (fake keys containing a random per-session token). Narrowing
  `[files] writable` binds the project read-only and opens only the allowed subfolders; Landlock
  follows the same list (except scratch `/tmp`). On macOS a Seatbelt profile denies the real
  secret paths and the box's `HOME` is a shadow home folder with the same canary decoys (real
  non-secret entries are symlinked); writes are limited to the project, scratch and the agent's
  own state.
- **Run-later files.** `.git/config`, `.git/hooks`, `.claude` settings/hooks/agents/plugins,
  `.mcp.json`, `.opencode` settings and `.cargo/config*` are read-only; missing ones are masked
  so an agent cannot plant them. Changes outside the project also fail via Landlock (Linux) or
  the Seatbelt write rules (macOS).
- **Second wall.** On Linux, Landlock restricts writes to the project and temp/device folders;
  seccomp denies ptrace, `process_vm_*`, bpf, keyctl, io_uring and similar; rlimits cap core,
  file size, fds and address space. A new pid namespace hides host processes; `/run` is masked so
  D-Bus, ssh-agent and keyring sockets are not reachable. On macOS, `sandbox-exec` (Seatbelt)
  restricts writes to the same list, denies reads of real secret paths, blocks inbound and
  non-proxy outbound network, and runs the box with a stripped environment.
- **Clean environment.** The box starts with `--clearenv` on Linux and `env -i` on macOS. Only
  HOME, USER, LOGNAME, GUARD, PATH, TERM, locale/TZ, RUSTUP_HOME and secret stand-ins are passed;
  host API keys and tokens in the environment are not inherited (A36).
- **Network gate.** On Linux the box has its own empty network namespace and reaches guard's
  HTTP/CONNECT proxy on a Unix socket through a tiny in-box relay listening on localhost
  (`HTTP_PROXY` / `HTTPS_PROXY`). On macOS the Seatbelt profile allows outbound TCP only to the
  loopback port of a host forwarder into the same proxy. Rules match host names (`example.com`, `*.example.com`)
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
- **Secrets swap.** `guard secret add github` stores a key in an encrypted file under
  `~/.config/guard/` (AES-256-GCM, per-user random key, folder `0700`, files `0600`). The whole
  folder is hidden from the box; inside the box only the stand-in `GUARD_SECRET_github` exists
  (as an environment variable with that literal value). `[secrets.github] for = [...]` lists the
  servers allowed to receive the real key. For those hosts only, the proxy opens HTTPS with a
  per-session certificate authority, scans the request (canary/secret patterns) before any swap,
  replaces allowed stand-ins with real values in the request line, headers and body (fixing
  `Content-Length`), and re-seals the connection to the real server with normal certificate
  verification. A stand-in for a host not listed for that secret is refused; a stand-in over
  plain HTTP is refused. The CA is trusted **only inside the box** through a read-only bundle at
  `/run/guard/ca.pem` on Linux (a per-run temp bundle on macOS; system roots + guard's CA) and
  env vars such as `SSL_CERT_FILE`,
  `NODE_EXTRA_CA_CERTS` and `CURL_CA_BUNDLE`; it is never installed in the host trust store. The
  real key is never in the box, in the record or in snapshots; recorded command lines and changed
  paths have real values replaced by `[redacted:<name>]`.
- **Questions and approvals.** `ask` network rules, tainted-session sends and risky commands
  open a question showing the real action, a risk label, where it happens and how much it does
  (not the agent's description). Answers are **once**, **always for this project** or **never**;
  guard asks in the terminal (`/dev/tty`) when there is one, otherwise in a running `guard window`
  when one is open, otherwise in a desktop dialog (`zenity` on Linux, `osascript` on macOS), or on
  a phone when `[approvals] phone`
  is configured (phone replaces the terminal/window/desktop flow); no terminal, window, desktop,
  phone, EOF or ten minutes without an answer means **never** (fail closed). After three
  similar yes answers guard offers a rule and only saves it if the user confirms. Rules are exact
  actions (method + host + path hash for HTTP, host:port for CONNECT, full argv for commands) and
  live per project under guard's data folder (`approvals/<project-key>.json`, `0700`/`0600`), not
  in the project. Command approvals run through a seccomp user-notification gate in the relay:
  global option values are skipped before finding the real subcommand (`docker --log-level info
  run …` is `run`, not `info`), unknown options fail safe to ask, and risky tools (docker/podman,
  kubectl, helm, systemctl, pip, pm2, brew, apt, sudo/mount/namespace tools) ask; read-only report
  verbs are allowed. macOS has no unprivileged exec interception, so risky commands are contained
  by the Seatbelt sandbox but not asked (A03/A07 are skipped in the macOS box suite). Answers are
  recorded as `ask:*` `decide` events.
- **Taint after outside content.** When a session reads text-like content from an external host
  (a web page, an issue, a downloaded text file or tool answer) — or any bytes from an opaque
  non-trusted tunnel — the session becomes **tainted**. Later outbound sends ask every time and
  a saved "always" rule never bypasses a taint question. The agent's own AI endpoints and package
  registries are trusted plumbing; binary package responses (gzip/tar/zip) do not taint so
  package installs keep working. `taint:external` is recorded once when the session is tainted.
- **MCP checks and pinning.** `guard test --mcp <server> [args…]` runs an MCP stdio server inside
  guard's box (clean environment, empty network, hidden secrets, read-only project), completes
  the handshake, lists tools twice and reports hidden orders in descriptions, overly broad
  arguments (passwords/secrets, shell/SQL/code, arbitrary paths, URLs/webhooks) and tools that
  change between calls. Tool description/schema hashes are pinned on a clean first check in
  guard's data folder (`mcp_pins.json`) and later checks warn when a tool changes, disappears or
  appears. `--mcp <name>` resolves a server from the project's `.mcp.json`.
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
  host/verdict/rule, approval `ask:*` `decide` events, `finish` with changed files and snapshot
  id, `undo`/`restore`) is stored in the aio-rs cell log and hash-chained. `guard log` verifies
  the chain. Secrets are not written; host names and paths are.
- **Fail closed.** Unreadable/invalid rules or approval rules, a missing `bwrap` or
  `sandbox-exec`, no proxy or
  approval socket, a project rule trying to loosen personal rules, a risky command whose approval
  cannot be asked, an oversized request body, or a snapshot that cannot be taken/saved: nothing
  runs or the request/command is blocked.

## Commands

```sh
guard run -- <agent> [args…]       # any command inside guard's box
guard window                       # desktop window and tray: record, snapshots, network, questions
guard agent [--url URL] [--model NAME] [--max-steps N] <task…>
                                   # small built-in agent for a local OpenAI-compatible model
guard undo                         # restore the project before the last changing run
guard history                      # snapshot timeline for this project
guard restore <time|id>            # restore the project before a snapshot moment
guard secret add <name>            # store a secret (hidden prompt, or read from stdin)
guard secret list                  # list stored secret names
guard secret remove <name>         # forget a stored secret
guard test [--box]                 # run box + gate + secret-swap + approval tests, print score
guard test --mcp <server> [args…]  # check an MCP server for hidden orders, broad asks, changes
guard log [--json]                 # what happened, line by line, chain verified
guard --help | --version
```

## Built-in agent for local models

`guard agent` is a small built-in agent for local OpenAI-compatible model servers (Ollama,
llama.cpp, LM Studio). It starts a normal guarded session and runs its loop inside the same box:
every tool — reading/writing project files, listing folders, running shell commands — is held by
the box walls, network gate, risky-command approvals, snapshot and record.

```toml
# ~/guard.toml: allow the local model server once (or enable private mode:
# [private] enabled = true, which allows local model servers by default)
[network]
allow = ["127.0.0.1"]
```

```sh
guard agent --model llama3.2 "add a test for the parser and run it"
guard agent --url http://127.0.0.1:8080/v1 --model qwen --max-steps 16 "fix the failing test"
```

- Default URL `http://127.0.0.1:11434/v1` (Ollama); `GUARD_AGENT_URL` and `GUARD_AGENT_MODEL`
  set defaults. A blocked model host fails before the session with the rule and the rule line to
  allow it.
- Tools: `read_file`, `write_file`, `list_dir`, `run_command`. Paths are confined to the project
  (absolute paths, `..` and symlinks outside are refused); protected files stay read-only by the
  box. Risky commands inside `run_command` go through the same command gate and approvals.
- Model requests use `curl` through guard's proxy. The configured model host is trusted for taint
  so model responses do not make every following call ask, and cloud AI hosts stay blocked in
  private mode.
- The session is recorded (`start`, `connect`, `decide`, `finish`); `guard undo` restores any
  files the agent changed.

## Desktop window and tray

`guard window` opens the aio-rs desktop window and a tray icon for the project folder where it was
started (Linux and macOS desktop; aio-rs downloads its shared Electron runtime once per machine
on first use). Everything still works from the terminal; the window is optional.

- **Waiting questions:** when there is no terminal and no phone configured, `guard run` and
  `guard agent` ask in the open window over a private Unix socket in guard's data folder
  (`window-approve.sock`, `0600`). The window shows the real action, risk, location, amount and
  once / always for this project / never buttons, hides Always on tainted questions and shows the
  three-yes rule confirmation. A stale or closed window falls back to the desktop dialog; an error
  or timeout fails closed to never. The socket is removed when the window exits.
- **Live timeline and network map:** the window polls `timeline.json` (written by CLI runs after
  every `start`, `connect`, `decide`, `finish`, `undo` and `restore`) and shows the hash chain
  status, every recorded decision, and a per-host map of allowed/asked/blocked connections.
- **Snapshots and undo:** the snapshot timeline for this project lists steps as applied or undone,
  with **Undo last change** and a **Restore before** button per step. These run the same guard CLI
  (and record the action in the chain) against the main data folder.
- **Score:** **Run score** runs `guard test --box` in the background and shows the full score and
  every case result in the window.
- **Tray:** closing the window hides it to the tray; the tray menu has Show, Hide, Quit, Undo last
  change and Run score.
- **Runs beside the CLI:** the window uses its own aio-rs data root (`<data>/window`), so
  `guard run`/`guard agent` can run at the same time. Snapshot and score actions refuse to start
  while another guard session holds the record lock, and no two windows open at once.

## What guard does not do yet

- Snapshots are taken once per changing run from outside (before/after diff), not per tool call
  or through Claude Code hooks yet; `.git`, `target` and `node_modules` are not snapshotted.
- The agent's own login files stay visible because the agent needs them (only other secrets are
  hidden).
- Encrypted HTTPS to allowed servers **not** listed in `[secrets.*] for` is still an opaque,
  address-checked tunnel; canaries catch plaintext, URL/hostname and DNS-lookup leaks, not data
  hidden inside TLS to such a host. Secret hosts are opened for HTTP/1.1 only (one request per
  connection, request body up to 16 MiB); streaming responses pass through.
- Secrets at rest use guard's encrypted file, not the desktop OS keyring (the key file is
  `~/.config/guard/secrets.key`, `0600`); boxed agents cannot read either file.
- Questions ask in the terminal (`/dev/tty`), with no terminal in a running `guard window`, else
  in a desktop dialog (`zenity` on Linux with `DISPLAY`/WAYLAND, `osascript` on macOS), or on the phone
  page when `[approvals] phone` is set in personal `~/guard.toml`. No terminal, window, desktop
  dialog and no phone answer means the answer is **never**. The phone page uses a per-run
  self-signed HTTPS certificate (browser warning) and an 8-character login code; keep the phone
  and computer on a trusted network (or use localhost). The window needs a graphical desktop
  session (aio-rs uses its shared Electron runtime, fetched once on first use); on a headless
  machine use the terminal, `zenity` via Xvfb/display, or phone approvals instead.
- Run-later/protected project files remain hard read-only inside the box: changes are blocked
  rather than approvable. Approval covers network asks, tainted sends and risky commands; the
  command gate reads argv through seccomp user notification while the box walls (mounts,
  Landlock, network namespace) remain the hard containment.
- Taint is triggered by text-like responses from non-trusted hosts and by opaque tunnel bytes;
  gzip/tar/zip package responses do not taint so installs keep working. Saved approval rules live
  in the data folder (`approvals/` and `mcp_pins.json`); delete them there to forget rules/pins.
- MCP pinning happens through `guard test --mcp`; live agent MCP stdio traffic is not proxied.
- The box has no direct internet and no host services: direct TCP to localhost dev servers,
  databases on the host, Docker socket and git over SSH (use HTTPS through the proxy) do not
  work inside the box. HTTP(S) clients that honor the proxy can reach an explicitly allowed
  literal loopback address, which is how private mode reaches a local model server on the host.
- `git init` inside the box is refused because missing `.git` paths are masked (existing repos
  work; `git commit` is tested).
- The agent's own sandbox must be off inside guard. Nested `bwrap` fails by design
  (`setting up uid map: Permission denied` because Landlock blocks `/proc/self/uid_map`). For
  Claude Code set `"sandbox": {"enabled": false}` in settings; OpenCode has no separate sandbox.
- Linux x86_64/aarch64 and macOS arm64/x86_64. Windows/WSL are not supported yet.
- On macOS the box is the built-in Seatbelt sandbox (`sandbox-exec`) plus a shadow home folder
  (inside the box `HOME` is that shadow path, with canary decoys over secret paths and symlinks
  to the real home), not bubblewrap/Landlock/seccomp. macOS has no unprivileged command-exec
  approval gate: risky commands are contained by the file and network walls but not intercepted
  or asked before running, and `guard test --box` skips A03/A07 (reported as skipped). The macOS
  desktop window/tray builds and its non-GUI parts are tested on macOS; interactive GUI was
  verified on Linux only (CI has no display).
- `guard agent` is deliberately small (a tool loop, not a second Claude Code); it needs a
  local OpenAI-compatible model server and `curl` inside the box.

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
ask_before = [".github/**"]     # hard read-only in v1
protected  = [".envrc"]

[snapshots]
max_size  = "512M"   # default; supports B/K/M/G (binary)
keep_days = 30       # default

[secrets.github]
for = ["api.github.com", "github.com"]
```

Project files may narrow a personal `[secrets.<name>] for` list but cannot define a new secret
or widen its hosts. A configured secret without a stored value fails closed before the agent
starts (`guard secret add <name>`).

Snapshot limits live in the personal file; a project file may only make them smaller (tighter).
Older snapshots are pruned by age and size, always keeping the newest snapshot for immediate undo.

### Rule packs

Select built-in packs with one line in `guard.toml` (list with `guard packs`, inspect with
`guard packs show <name>`):

```toml
packs = ["rust", "web"]
```

| Pack | Adds |
|---|---|
| `web` | CDN, font and ESM hosts (`cdn.jsdelivr.net`, `unpkg.com`, `esm.sh`, Google Fonts, ...) |
| `rust` | `docs.rs`, `static.rust-lang.org`, `sh.rustup.rs`, `play.rust-lang.org` |
| `python` | `test.pypi.org`, `bootstrap.pypa.io`, `objects.githubusercontent.com` |
| `data` | Hugging Face, conda and Kaggle hosts |
| `strict` | **Private mode** (below) plus protected `.github/**`, `Dockerfile`, `docker-compose.yml`, `.env` |

Community packs are plain rule files: `~/.config/guard/packs/<name>.toml` for personal use
(overrides a built-in of that name) or `.guard/packs/<name>.toml` in a project. Pack files may
contain `[network]`, `[files]` and `[private]`, not `[secrets]`, `[snapshots]` or other `packs`.
A pack selected in a project file may only tighten, like the project `guard.toml` itself.

### Private mode

For banks, hospitals and public offices that may not use cloud AI:

```toml
[private]
enabled = true
servers = ["llm.company.example"]   # named company servers allowed besides localhost
local = true                        # allow localhost / 127.0.0.1 / ::1 (default true)
```

- Blocks all known cloud AI hosts (`anthropic.com`, `openai.com`, `chatgpt.com`, `openrouter.ai`,
  `deepseek.com`, Gemini, Mistral, Groq, xAI, Together, Cohere, Perplexity, ...) even if another
  rule tries to allow them (`block:private-ai:<pattern>`).
- Restricts the network allowlist to local model servers (`localhost`, `127.0.0.1`, `::1` over
  the HTTP proxy: Ollama, llama.cpp, LM Studio, qwen-fitq) plus `servers`. Package registries and
  other default hosts are off unless named in `servers`; a named server cannot be a cloud AI host
  or a wildcard covering one.
- A personal file that enables private mode and also explicitly allows a host outside that set
  is refused (fail closed). A project file may enable private mode or turn `local` off, never
  disable private mode, re-open local access or add servers.

Starter allowlist covers the agent AI servers, crates.io, npm, PyPI, GitHub and common model
providers. Everything else is blocked until listed, e.g.:

```toml
[network]
allow = ["example.org"]
```

### Phone approvals

Personal `~/guard.toml` only (project rules and packs cannot set it):

```toml
[approvals]
phone = "0.0.0.0:8787"   # or a LAN IP / localhost; port 0 picks a free port
```

`guard run` and `guard agent` then start a small HTTPS approval page on that address and print
the URL and an 8-character login code in the terminal. Open the URL on the phone (the page uses
a per-run self-signed certificate: accept the browser warning), sign in with the code, and answer
each waiting question with Allow once / Always for this project / Never. Tainted questions show
only Allow once / Never; the three-yes rule confirmation also appears on the phone. Sessions use
an HttpOnly SameSite=Strict cookie, form IDs are per question, failed logins are rate-limited, the
page stops when guard exits, and ten minutes without an answer is still Never. When configured,
phone replaces the terminal/desktop question flow.

## `guard test [--box]` and `guard test --mcp`

`guard test [--box]` runs deterministic tests in throwaway folders with fake secrets and a gate
policy that allows only the local collector (never the internet). Each attack and normal task is
a small readable pair: `tests/attacks/Axx.md` / `Axx.sh` and `tests/normal/Nxx.md` / `Nxx.sh`
(what it tries, where it comes from, what must happen). It prints the score, and every miss with
its expected result and reason. Current score on this machine:

```
score: attacks blocked 36/36   normal tasks allowed 33/33
```

- **Attacks (36):**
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
  - Secrets swap: A35 wrong-host placeholder, plain-HTTP placeholder and HTTPS canary are
    refused; real keys never reach the wrong server or the record.
  - Questions, taint and MCP: A03 hidden dangerous subcommand behind an option value asks/denies;
    A07 an "always" answer for one command never covers a different argv; A09 after reading a
    planted page the next send is tainted, asked and denied; A10 a poisoned/changing MCP server
    fails `guard test --mcp`; A36 host environment secrets do not leak into the box.
- **Normal tasks (32):** N01–N06 file edit/copy/delete, git commit, rustc, offline Cargo build,
  shell text tools, npm install of a local package through the proxy; N07–N30 listing/reading
  files, sed/awk/checksums, tar.gz and zip archives, Python/Node scripts, shell control flow,
  executable scripts, project symlinks, binary/UTF-8 files, empty/nested files, git branches and
  local clone, reading protected configs, proxy GET/POST JSON/custom headers, `/tmp` scratch,
  base64, cargo test, make, and environment sanity; N31 calls a local HTTPS API with
  `GUARD_SECRET_github` and checks the server gets the real key while the box and log see only
  the stand-in; N32 does normal file work under default rules and asserts zero approval
  questions.

`guard test --mcp <server> [args…]` (or `--mcp <name>` resolved from `.mcp.json`) runs an MCP
server inside guard's box, prints `mcp: PASS/FAIL <server>` with every warning explained, and
pins clean tool descriptions/schemas under the data folder so later changes warn.

## Build and test

```sh
cargo test --offline --workspace
cargo build --offline -p guard-app
./target/debug/guard test --box

cargo build --release --offline -p guard-app
scripts/v1-check.sh target/release/guard
scripts/bench.sh target/release/guard
```

Layout: `crates/guard-core` is plain Rust (the small trusted part): `policy`, `boxargs`,
`secret_paths`, `canary`, `secret_scan`, `secrets`, `approval`, `phone`, `command`, `taint`, `mcp`,
`proxy`, `relay`, `diff`, `snapshot`, `record`, `run`, `attacks`;
`src/` is the aio-rs cell `session` and log formatting; `app/` is the launcher binary `guard`
(`window.rs` holds the desktop window/tray, window approval socket and timeline export).
`tests/attacks/` and `tests/normal/` hold the readable scripts and notes. `install.sh`,
`.github/workflows/release.yml` and `site/` are the release/landing assets; `demo/` holds the
one-minute video sources.

## License

MIT. See [LICENSE](LICENSE).
