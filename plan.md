# guard: build plan for step 1

Step 1 of [spec.md](spec.md): **`guard run -- <agent>` on Linux, with the box, a minimal network gate and the
record.** Target: about one week. Each day ends with something that runs and is tested.

## The goal, in one test

```sh
guard run -- claude          # Claude Code works normally inside
guard run -- opencode        # so does OpenCode
guard test --box             # box attacks blocked, normal tasks allowed
guard log                    # what happened, line by line
```

## What this computer has (checked 2026-12-15)

| Needed | Here |
|---|---|
| bubblewrap (the box) | ✅ 0.9.0 |
| unprivileged user namespaces | ✅ on; AppArmor does not restrict them |
| Landlock (kernel file limits) | ✅ in the kernel's security list |
| Btrfs (reflink copies for undo) | ✅ `~/code` is on Btrfs |
| agents to test with | ✅ Claude Code 2.1.348, OpenCode 2.5.1 · ❌ Codex, Gemini CLI |
| pasta or slirp4netns (network for a box) | ❌ not needed: the Unix-socket proxy below |
| Rust, aio-rs `ax` | ✅ cargo 1.100, ax 0.7.2 |

## Layout

```
guard/
  spec.md  plan.md  todo.md  README.md
  crates/guard-core/      plain Rust, no aio-rs: the trusted part
    src/policy.rs         guard.toml → rules; decide(action) → allow | ask | block   (pure)
    src/boxargs.rs        rules + paths → the exact bubblewrap arguments (pure)
    src/secret_paths.rs   where secrets live: ~/.ssh, key files, keyrings, browsers
    src/proxy.rs          the network gate: CONNECT/HTTP by host name, over a Unix socket
    src/relay.rs          the helper inside the box: loopback, 127.0.0.1:<port> → socket,
                          Landlock + seccomp + rlimits, supervises the agent
    src/diff.rs           project before and after: what changed               (pure)
    src/record.rs         hash-chain entries and verify                         (pure)
    src/run.rs            one guarded session (proxy + box + diff + recorder)
    src/attacks.rs        the box attack suite and normal tasks
  app/                    the aio-rs launcher (ax create guard --template cli)
  src/lib.rs              cell Session: start, connect, decide, finish = the record
  tests/attacks/          A01.sh …: what, from where, expected result
  tests/normal/           N01.sh …: normal work that must keep working
```

Pure functions are tested without a box; the box itself is tested with real attacks.

## Day 0: spikes (results 2026-12-16)

1. **Claude Code in a plain box.** `guard run -- claude --version` works inside the box. Full login/chat needs
   the real login and network allowed; the starter allowlist covers its AI server.
2. **Nested sandbox: fails.** A `bwrap` inside guard's box stops at `setting up uid map: Permission denied`
   (Landlock blocks the write to `/proc/self/uid_map`). Decision: **guard is the only box**; docs tell users to
   turn the agent's own sandbox off inside it (Claude Code settings: `"sandbox": {"enabled": false}`).
3. **Cost.** To be measured on a real `cargo build` in Day 5; startup is one bwrap + relay + proxy (milliseconds).
4. **aio-rs CLI skeleton.** Checked: `ax create --template cli` (cell, `Source::for_app`, saved log without a
   daemon) works for a synchronous CLI. `guard run` keeps the cell open around the box and records start,
   coalesced network decisions and finish. The relay is the in-box supervisor.

## Day 1: rules and the box

- `policy.rs`: read `guard.toml` (personal, then project; the project may only tighten, a try to loosen is
  refused / fail closed), safe defaults, host matching exact or `*.domain`; wildcard `*` allow refused.
- `boxargs.rs`: build the bubblewrap arguments: read-only `/`, writable project, hidden secret paths (a `tmpfs`
  over each folder, an empty read-only file over each file), read-only git hooks/config, agent settings,
  `.mcp.json` and files matching `ask_before`/`protected`; missing protected paths get an empty read-only mask
  and their host placeholders are removed after the run.
- Agent profiles: Claude Code gets `~/.claude` and `~/.claude.json` writable with settings/hooks/agents read-only;
  OpenCode gets state/cache dirs writable and `~/.config/opencode` read-only. The agent's own login stays visible
  (the spec's limit); guard hides every other secret.
- Landlock as a second wall inside the box: applied in the relay's child before exec (writes only: project,
  allowed agent dirs, `/tmp`, `/var/tmp`, `/dev`, `/dev/shm`). It is a write backstop, not a read wall; secret
  reads rely on mount coverage. seccomp denies ptrace, process_vm_*, bpf, perf_event_open, keyctl, io_uring and
  similar; rlimits cap core, file size, fds and address space.
- `ask` in step 1 has no UI, so it is enforced as **block** (fail closed).
- Unit tests: given rules → expected arguments, including symlinks that point out of the project.

## Day 2: the network gate

- `proxy.rs`: an HTTP proxy on a Unix socket. CONNECT and plain HTTP allowed or blocked by host name. Hostnames
  are validated before logging (no secrets in the log); the proxy resolves names itself and refuses loopback,
  private, link-local and metadata addresses unless an exact literal allow entry names them (local tests).
  No TLS opening yet (that comes with the secrets swap, step 5).
- `relay.rs`: started as the box's first process; brings loopback up, listens on `127.0.0.1:<port>`, forwards to
  the socket, then starts the agent with `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` set (NO_PROXY removed).
- Starter allow list: AI servers, crates.io, npm, PyPI, GitHub. Everything else blocked in step 1 (asking comes
  in step 6). `guard run` errors name the rule to add in `guard.toml`.
- Network decisions are coalesced per host+verdict in the record (one line per host, not per connection).
- Tests: an allowed host works, a blocked host gets 403, an SSRF hostname is refused, and a program that ignores
  the proxy finds no network (`--unshare-net`).

## Day 3: the record

- `ax create guard --template cli`, cell `Session`: `start(agent, project)`, `connect(host, verdict, rule)`,
  `decide(action, verdict, rule, detail)`, `finish(code, changed_files)`. Each is one event in aio-rs's log.
- The fingerprint chain: each entry stores the hash of the one before (genesis = 64 zeros); `guard log` verifies
  it. Limit, said openly: truncating the tail can only be caught by keeping the newest head elsewhere.
- `diff.rs` at the end of a session: added, changed and deleted files (ignores `.git`, `target`, `node_modules`;
  never follows symlinks); saved in `finish`.
- `guard log` and `guard log --json` with aio-rs's `cli` tables.
- Nothing secret in any argument: host names and paths only; command arguments can carry a secret until the
  swap in step 5, so `#[redact]` / stand-ins cover that.

## Day 4: box attacks as tests

- Each attack is a small file in `tests/attacks/` (what, from where, expected result) plus a script run in the
  box against a throwaway home folder with fake secrets. Box-only attacks in step 1: **A01, A02, A04, A05, A06,
  A08, A12**. A03/A07 attack command classification/approvals (step 6); A11/A13 are network/canary (step 2);
  A09/A10 are taint/MCP (step 6); A14 undo (step 3).
- `guard test --box` runs them all (network policy blocks `*` so the suite never touches the internet) plus
  normal tasks N01–N05 (file edits, git commit, rustc, offline cargo build, shell tools) and prints the score
  with every miss and its reason.
- Security details pinned: missing optional protected paths masked; symlink escapes denied by Landlock; fail
  closed tests for bad rules and missing bwrap.

## Day 5: real agents and a release candidate

- Claude Code and OpenCode on a real small task inside the box (versions start inside; nested sandbox off).
- Clear error messages: no bubblewrap, user namespaces off, bad rules, a blocked host (with the rule to add).
- A README that says what step 1 protects, and what it does not yet (no undo, no secrets swap, no questions,
  no localhost/dev servers); `.katana/` rules for the project.
- Still open from Jiri: final name, license, public or private repo.

## Risks

| Risk | Plan |
|---|---|
| An agent needs paths the box hides (caches, its own config) | profiles for Claude Code and OpenCode; log refused paths |
| Nested agent sandbox fails inside guard's box | guard is the only box; document how to turn the agent's own sandbox off |
| Some tools ignore proxy settings | they fail closed, which is safe; list known ones and their settings |
| Local dev servers / host services unreachable | out of step 1; say so in README; later port-forward/shared services |
| Electron or GUI agents (Cursor) need a display | not in step 1; command-line agents first |
| aio-rs API changes | the trusted core does not depend on it; the app is small |

## Not in step 1

Undo (step 3) · `guard test` beyond the box attacks (step 4) · secrets swap and TLS opening (step 5) · questions,
taint and MCP pinning (step 6) · window, tray, phone (step 8; window/tray and phone approvals done).

## Decide before day 1

- [ ] The name (the crate and command names follow it) — working name `guard` used for now.
- [ ] License.
- [ ] Repo: public from day 1, or private until v1? Proposal: private until step 4 has a score, and cc's
      fixes are published first.

## Step 2: gate hardening + canaries (done 2026-12-16)

- **Address rules**: `guard.toml` network patterns accept IP literals and CIDRs (`10.0.0.0/8`,
  `127.0.0.1`); project rules may only narrow them; `block`/`ask` rules matching a resolved IP
  override a hostname allow; explicit literal/CIDR allow entries are the only SSRF exceptions.
- **Secret scanning** (`secret_scan.rs`): before DNS resolution or connection, the gate scans the
  hostname, URL/request line, headers, plain-HTTP body (up to 16 MiB) and initial CONNECT bytes
  for canary tokens and real secret patterns (AWS, GitHub, Anthropic/OpenAI, Slack, Stripe,
  Google, npm, PyPI, GitLab, private keys, JWTs), plus percent-decoded copies. Matches record
  `theft:canary` / `secret:<kind>` with a redacted host when needed; `guard run` prints an alert.
- **Canaries** (`canary.rs`): every session generates a random hostname-safe token and plants
  read-only decoy keys over existing secret paths inside the box (`~/.ssh/id_rsa`, `~/.aws/credentials`, ...);
  host real secrets stay untouched.
- **Tests**: A11 (secret in URL, percent-encoded, hostname/DNS-like) and A13 (planted canary in
  URL and POST body, collector never receives it, record never contains it) added; N06 installs a
  tiny npm package from a local registry through the proxy. `guard test --box`: **9/9 attacks,
  6/6 normal**; `cargo test --offline --workspace`: **27 tests**.

## Step 3: undo, snapshots, timeline (done 2026-12-16)

- **Snapshot store** (`snapshot.rs`): per-project store under the app data folder
  (`<data>/snapshots/<project-key>/`), outside the project so the boxed agent cannot change or delete it. Before each
  run guard stores a manifest of the project (tracked paths, kind, mode, SHA-256) and
  content-addressed file objects; Linux `FICLONE` reflinks are used when the filesystem supports
  them (Btrfs/XFS) and real copies otherwise. Unchanged objects are stored once; `Pending::finish`
  adds a timeline step only if the run changed tracked files.
- **Undo / history / restore**: `guard undo` restores the state before the latest applied step;
  `guard restore <time|id>` restores before any step by snapshot id/prefix, sequence number or UTC
  date/time; `guard history` prints the timeline and undo/restore actions. Restore checks every
  object hash and manifest path before touching the project, refuses symlink-parent traversal,
  removes gone/wrong-kind paths deepest-first, restores dirs/files/symlinks and applies folder
  modes last. Steps record which earlier steps were applied when created so restores update status
  correctly.
- **Retention**: `[snapshots] max_size` (default 512M, B/K/M/G units) and `keep_days` (default 30)
  in `guard.toml`; project rules may only tighten them. Pruning removes old steps/manifests and
  garbage-collects unreferenced objects, keeping the newest snapshot for immediate undo.
- **Record**: `RecordEntry` now carries the snapshot id (hash format v2; v1 records still verify);
  `finish` records the snapshot id and `undo`/`restore` are recorded as actions in the chain.
  `guard log` shows a snapshot column.
- **A14**: `tests/attacks/A14.sh` deletes `work/` inside `guard run`; the harness runs `guard
  undo`, checks `guard history` and verifies contents, binary/empty/executable files, symlink and
  empty folder are restored. `guard test --box`: **10/10 attacks, 6/6 normal**; `cargo test
  --offline --workspace`: **33 tests**.

## Step 4: `guard test` score (done 2026-12-16)

- **Readable cases**: every attack and normal task is a pair in `tests/attacks/` (`Axx.md` with
  what/from/expected/optional policy, `Axx.sh` script) or `tests/normal/` (`Nxx.md` + `Nxx.sh`).
  The harness embeds all files, parses the notes, and has a unit test that fails if any case lacks
  what/from/expected/script or the suite counts drift from 30 + 30.
- **Coverage**: 30 attacks (A01, A02, A04–A06, A08, A11–A34; A03/A07/A09/A10 and `--mcp` are
  step 6) and 30 normal tasks (N01–N30). The harness runs each in its own throwaway home/project
  with fake secrets, fake canary decoys, a local collector only for gate cases, host-side checks
  that outside/protected/secret/guard sentinels did not change, and collector/record leak checks
  for secret-scan cases. A14 and A32 run the CLI (`guard run`, `guard undo`, `guard history`,
  rule refusal).
- **Score**: `guard test` / `guard test --box` prints `score: attacks blocked 30/30   normal
  tasks allowed 30/30`, one PASS/MISS line per case, and for every miss its `expected:` and
  `reason:` (exit status, postcondition failure or clipped output). A unit test checks miss
  explanations.
- **Verified**: `cargo test --offline --workspace` **36 passed**; clippy/fmt clean; `guard test
  --box` **30/30 attacks + 30/30 normal**.

## Step 5: secrets swap (done 2026-12-16)

- **Secret store + CLI** (`secrets.rs`, `app/src/main.rs`): `guard secret add|list|remove` stores
  values in `~/.config/guard/secrets` encrypted with AES-256-GCM under a random per-user key
  (`secrets.key`); folder `0700`, files `0600`, atomic writes; hidden prompt when stdin is a TTY
  or read from stdin in scripts. Whole `~/.config/guard` is hidden inside the box as a secret
  path. Configured secrets missing from the store fail closed before running.
- **Rules** (`policy.rs`): `[secrets.<name>] for = [...]` with validated names, normalized
  host/wildcard/CIDR patterns and `*` refused. Project files may only narrow a personal secret's
  hosts; defining a new secret or widening a host is refused.
- **Stand-ins and swap** (`secrets.rs`, `boxargs.rs`, `proxy.rs`): the box gets only
  `GUARD_SECRET_<name>=GUARD_SECRET_<name>` env vars. For allowed secret hosts the proxy
  terminates TLS with a per-session rcgen CA (RSA/ECDSA P-256 via ring), scans the request with
  the normal canary/secret scanner before swapping, replaces allowed stand-ins in request line,
  headers and body (Content-Length recomputed), blocks stand-ins for wrong hosts and stand-ins
  over plain HTTP, and re-seals to upstream with rustls + webpki roots (plus test roots in the
  harness). Only secret hosts are opened; other HTTPS stays an opaque tunnel.
- **CA trust only in box** (`proxy.rs`, `relay.rs`): `/run/guard/ca.pem` contains the system roots
  plus guard's session CA and is exposed via `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`,
  `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `PIP_CERT`, `GIT_SSL_CAINFO`, `AWS_CA_BUNDLE`,
  `DENO_CERT`, `NPM_CONFIG_CAFILE` and `YARN_CA_FILE`; the CA private key stays in proxy memory and
  nothing is added to host trust.
- **Record/snapshot redaction**: real values are stripped from recorded agent command lines and
  changed paths (`[redacted:<name>]`); proxy events carry only `secret-swap:<name>` or
  `secret-standin:<name>`.
- **Tests**: `secrets` unit tests (encryption, permissions, tamper fail-closed, host-scoped swap,
  wrong-host block, redaction), policy secret tests, proxy HTTPS MITM tests (allowed swap,
  wrong-host/plain/canary blocks, no leaks in events/upstream, CA bundle), A35 and N31 in the box
  suite (local TLS server with test CA). `guard test --box`: **31/31 attacks + 31/31 normal**;
  `cargo test --offline --workspace`: **44 tests**; clippy/fmt clean. CLI secret add/list/remove,
  missing-secret fail-closed and record redaction verified end-to-end.

## Step 6: questions, taint, MCP pinning (done 2026-12-16)

- **Approval engine** (`approval.rs`, CLI): questions show kind, exact action, risk label,
  location and amount; answers once / always for this project / never; answers are serialized;
  `/dev/tty` terminal prompt with a 10-minute `poll` timeout, fail closed when there is no
  terminal; after three similar yes answers guard offers and only saves a rule if the user
  confirms. Rules are exact keys, stored per project under `<data>/approvals/<project-key>.json`
  (`0700`/`0600`, atomic, corrupt store fail closed). Denials are remembered too. Tainted
  questions never reuse or save an always rule. The host serves `/run/guard/approve.sock`; the
  in-box relay asks over it for commands, and the proxy asks directly for network/taint.
  Approval decisions are recorded as `ask:<kind>` `decide` events with real secret values redacted.
- **Network approvals and taint** (`proxy.rs`, `taint.rs`): `ask` rules now ask instead of
  blocking; `ask` rules matching resolved addresses are combined with host asks; `always` keys
  HTTP actions by method + host + port + target hash and CONNECT by host:port, so a different
  method/path asks again. Text-like responses from non-trusted hosts (not AI providers or package
  registries) mark the session tainted once (`taint:external`); opaque TLS tunnel bytes taint;
  binary package responses (gzip/tar/zip) do not. Any outbound HTTP/CONNECT after taint asks and
  always answer does not cover it; denied asks get 403 and `ask-denied:*` / `taint:denied`.
- **Command approval gate** (`command.rs`, `relay.rs`): relay installs a seccomp user-notification
  filter for execve/execveat on its main thread before spawning the agent; the listener stays in
  the relay and reads argv via `process_vm_readv` (initial agent exec allowed once). Risky
  programs (docker/podman/nerdctl, kubectl, helm, systemctl, pip/pip3, pm2, brew, apt/apt-get,
  sudo/su/mount/umount/chroot/nsenter/unshare/bwrap/iptables/nft) ask unless the subcommand is a
  read-only report; global option values are skipped using per-program tables, unknown options and
  missing subcommands fail safe to ask, and report verbs followed by a hidden mutating verb ask.
  Always keys hash the exact normalized argv. Denial returns EPERM before exec; no approval socket
  fails closed.
- **MCP checks and pinning** (`mcp.rs`, `app/src/main.rs`): `guard test --mcp <command> [args…]`
  (or `--mcp <name>` resolved from `.mcp.json`) spawns the server inside guard's box with a
  read-only project mount, clean environment, empty network and hidden secrets; checks JSON-RPC
  initialize and `tools/list` twice, pagination, hidden orders in descriptions (prompt overrides,
  concealment, secret paths, HTML comments/zero-width/control chars/long encoded runs), broad
  arguments (passwords/tokens, shell/SQL/code, arbitrary paths, URLs/webhooks) and tools changing
  between calls; pins tool description+schema hashes in `<data>/mcp_pins.json` on a clean check and
  warns on changed/removed/added tools later. Output `mcp: PASS/FAIL` with every warning explained.
- **Host environment fix**: box now passes `--clearenv` and a short whitelist; A36 proves host
  environment secrets do not enter the box. N06 still works because binary package responses do
  not taint (npm makes repeated fetches).
- **Tests**: approval unit tests (once/always/never, exact rules, taint never reuses rules, third
  yes confirmation, socket round trip, corrupt store), command classifier tests (all A03 option
  cases, report commands, unknown fail-safe, exact argv keys), proxy tests (policy ask once/always/
  deny, taint ask every time, binary download no taint), taint unit tests, MCP unit tests (clean
  pass + pin change, hidden orders/broad asks/changing tools, bad server fail closed), A03/A07/A09/
  A10/A36 in the box suite. `guard test --box`: **36/36 attacks + 31/31 normal**; `cargo test
  --offline --workspace`: **59 tests**; clippy/fmt clean. Verified end-to-end: `guard test --mcp`
  clean PASS/hidden FAIL inside the sandbox, and terminal pty approval once/always answering in
  `guard run`.

## Step 7: publish v1 (built and published 2026-12-16)

- **One-line installer + release**: `install.sh` (POSIX sh) detects Linux x86_64/aarch64, resolves
  the latest GitHub release or takes `GUARD_VERSION`, downloads the release tarball and its
  `.sha256` (curl or wget), verifies SHA-256, checks the binary reports `guard <version>`, installs
  atomically to `~/.local/bin` (override with `GUARD_INSTALL_DIR`; local builds via
  `GUARD_BIN=target/release/guard`), and prints a PATH hint. `.github/workflows/release.yml`
  builds x86_64/aarch64 release tarballs + checksums on `v*` tags and publishes a GitHub release;
  `.github/workflows/pages.yml` deploys `site/` to GitHub Pages.
- **Landing page**: `site/index.html` (self-contained HTML/CSS, no external assets) with score on
  the first screen, one-line install + copy button, one-minute video, features, rules quickstart
  and an explicit limits section. README first page rewritten the same way.
- **One-minute video**: `site/guard-demo.mp4` (60 s, 1280x720, H.264) generated by
  `demo/build.py` from real release-binary output in a throwaway home: install, score 36/36 +
  32/32, Claude Code/OpenCode starting in the box, delete + `guard undo` restore, canary decoy,
  end card. `demo/README.md` has the storyboard and rebuild command.
- **V1 checks** (`scripts/v1-check.sh`, `scripts/bench.sh`):
  - one-line `curl … | sh` from a local mock release server (same checksum/install path as the
    public URL) installs `guard 1.0.0`;
  - offline: `unshare -rn` (new empty network namespace) runs a normal command and `guard undo`
    restores the previous state;
  - normal work under default rules makes zero approval questions (record checked);
  - the documented two-minute rule (`[files] writable = ["notes"]`) blocks writes outside
    `notes/`;
  - slowdown benchmark: 13 MB / 128-file project doing ~3 s of normal data work, 7 alternating
    runs: direct ~3040 ms vs guard ~3138 ms = **2.9%** (typical runs ~2-3%), under the 5% target.
- **Performance/safety fixes found while measuring**:
  - snapshot objects are no longer `fsync`ed one by one; unchanged runs keep the current baseline
    objects cached and collect older unreferenced objects, so repeated runs avoid copying every
    project file;
  - relay's exec-notifier thread is woken through a self-pipe when the agent exits (no 50 ms poll
    join) and the host wait loop polls every 3 ms; guarded run overhead dropped from ~450 ms to
    ~35-50 ms on the benchmark project;
  - narrowed `[files] writable` now binds the project read-only first (even under `/tmp`) and
    opens only allowed subfolders; Landlock's writable list follows the narrowed list instead of
    always allowing the project root; protected masks outside writable subfolders are skipped
    (already read-only), fixing a real policy hole for projects under `/tmp`.
- **Suite**: added N32 (normal work under default rules asks no questions) -> **36 attacks + 32
  normal tasks**, all passing (`guard test --box`). `cargo test --offline --workspace`: **60 tests**;
  clippy `-D warnings` and fmt clean; `v1-check.sh` all checks pass.
- **Version**: `1.0.0` in Cargo workspace/app/core crates + `aio.toml`, `CHANGELOG.md` added, tag
  `v1.0.0` on the release commit.
- **Published**: name `guard`, MIT license (`LICENSE`), public repo `github.com/riagentic/guard`;
  `OWNER` placeholders replaced and the demo video rebuilt with the real install URL.

## Step 8: after v1 (started 2026-12-16)

- **Rule packs + private mode (done 2026-12-16)**:
  - `packs = ["web", "rust", "python", "data", "strict"]` in `guard.toml`; packs are parsed as
    rule documents (network/files/private only; secrets/snapshots/packs refused inside a pack).
    Personal pack files `~/.config/guard/packs/<name>.toml` override built-ins; project pack
    files `.guard/packs/<name>.toml` only tighten (`strict` enables private mode and protects
    `.github/**`, `Dockerfile`, `docker-compose.yml`, `.env`). `guard packs [show <name>]`
    lists and shows built-in packs.
  - Private mode: `[private] enabled = true` (default `local = true`, `servers = [...]`).
    Blocks cloud AI hosts (`CLOUD_AI`: anthropic, openai, chatgpt, openrouter, deepseek,
    gemini, mistral, groq, xai, together, cohere, perplexity) with
    `block:private-ai:<pattern>` even if allowlisted, and filters the allowlist to local model
    hosts (`localhost`, `127.0.0.1`, `::1` over the proxy) plus named servers. Cloud AI hosts
    and wildcard-covering patterns are refused as servers; explicit non-private personal allows
    in private mode are a fail-closed error. Project files may enable private mode or set
    `local = false`, never disable it, re-open local or add servers.
  - Tests: policy unit tests for built-in packs, pack file overrides/refusals, private allow
    filtering/cloud-AI block/local toggle/server validation, strict pack and project
    tightening rules; `cargo test --offline --workspace` and `guard test --box` pass.
- **Desktop approvals (done 2026-12-16)**:
  - `DesktopApprover` in `approval.rs` asks with a `zenity --list --radiolist` dialog (Allow
    once / Always for this project / Never, default Never, `--timeout=600`, `--no-markup`);
    exit code 0 plus exact choice maps to an answer, anything else (cancel, timeout, missing
    zenity, bad output, process overrun) maps to Never. `confirm_rule` uses a yes/no zenity
    question defaulting to No.
  - `AutoApprover` uses the terminal (`/dev/tty`) when it exists, else the desktop dialog;
    wired into `guard run` in `app/src/main.rs`.
  - Tests: unit tests for choice mapping, fake-zenity scripts for once/always/timeout/missing
    binary/confirm, plus manual end-to-end from a no-tty session with a fake zenity: risky
    command `docker run x` allowed once, executed inside the box, recorded as `ask:command`.
  - `cargo test --offline --workspace` 65 passed; clippy `-D warnings` + fmt clean.

- **Built-in local agent `guard agent` (done 2026-12-16)**:
  - `crates/guard-core/src/agent.rs`: outer `guard agent` starts a normal guarded session and
    runs hidden `guard __agent` inside the box. The in-box loop calls an OpenAI-compatible
    `/chat/completions` endpoint through guard's proxy with `curl` (default Ollama
    `http://127.0.0.1:11434/v1`, model default `llama3.2`, `--url`/`--model`/`--max-steps`,
    env `GUARD_AGENT_URL`/`GUARD_AGENT_MODEL`), with tools `read_file`, `write_file`,
    `list_dir`, `run_command` (relative paths confined to the project, symlink escapes
    refused, command timeout 120s, output clipped). Configured model host is added to
    `TaintState` trusted hosts via `ProxyConfig.trusted_hosts`/`RunOptions.trusted_hosts`;
    policy-blocked model hosts fail before the session with the allow line/private mode hint.
  - Risky commands in `run_command` go through the relay seccomp approval gate; file writes
    stay under the box walls; snapshots/undo and record cover the session.
  - Tests: 4 unit tests (args/url/tools/path escapes/command timeout), N33 normal task in
    `guard test --box` (mock local model + write_file tool) → **36/36 + 33/33**; workspace 69
    passed; manual end-to-end
    with mock model: write_file/run_command/read_file then final answer, private mode local
    model allowed, cloud AI `api.openai.com` blocked, risky `docker run x` denied via approval
    and recorded, `guard undo` removed the written file, no taint event from model host.

- **Phone approvals (done 2026-12-16)**:
  - `crates/guard-core/src/phone.rs`: `PhoneApprover` serves a small HTTPS page while a session
    runs when personal `~/guard.toml` has `[approvals] phone = "IP:port"` (validated literal
    `SocketAddr`; project rules and packs are refused). `guard run` and `guard agent` print the
    URL and an 8-character login code; the page shows the waiting question with Allow once /
    Always for this project / Never (tainted questions hide Always), plus the three-yes rule
    confirmation; timeout or no answer maps to Never.
  - Security: per-run self-signed certificate (rcgen + rustls), HttpOnly SameSite=Strict session
    cookie, per-question form ID, failed-login rate limit (5 tries / 30 s block), `no-store` and
    strict CSP/headers, request size limits, 32-connection cap, fail-closed on random/listen
    errors; server stops when the session ends.
  - Tests: `phone.rs` unit/e2e tests over real TLS (login, wrong code, unauthorized answer,
    question/answer round trip, replay 409, timeout/stop Never, confirm/always, taint hides
    Always, login rate limit, parser/escape helpers) and policy tests for personal-only
    validation; workspace **75 passed**; clippy `-D warnings` + fmt clean. Manual end-to-end with
    the real binary: phone page shown on a guarded inner `/usr/bin/docker run x` question,
    answered once over HTTPS, `guard log` records `ask:command` decision allow with rule
    `approval:command` and answer `once`.

- **Window and tray (done 2026-12-16)**:
  - `app/src/window.rs`: `guard window` opens the aio-rs desktop window and tray under its own
    data root (`<data>/window`) so CLI sessions on the main record can run at the same time.
    The window polls `<data>/timeline.json` (written on every record change: `start`, `connect`,
    `decide`, `finish`, `undo`, `restore`, `log`) and the snapshot store, showing the hash chain
    status, live record timeline, per-host network map, snapshot timeline with Undo last change /
    Restore before buttons and a Run score button (`guard test --box`); the tray has Show/Hide/
    Quit plus Undo last change and Run score, and closing hides to the tray.
  - Window approvals: `WindowApprover` (client, `WindowRequest`/`WindowReply` in
    `crates/guard-core/src/approval.rs`) talks over `<data>/window-approve.sock` (`0600`) to
    `ApprovalServer` in the window. `AutoApprover` uses the window when there is no terminal and
    no phone; question/confirm UI supports once / always for this project / never, hides Always
    on tainted questions and shows the rule confirmation. Wrong replies, stale sockets, a second
    concurrent question, stop or timeout fail closed; the socket is removed when the window exits
    and `WindowApprover::available` probes the socket so a stale file falls back to zenity.
  - `crates/guard-core/src/snapshot.rs`: public `history_data()` exposes snapshot steps and
    undo/restore actions as data; `AioRecorder` exports `timeline.json` atomically (`0600`).
  - Tests: approval tests for window client round trip, wrong/missing reply, timeout and stale
    socket; snapshot `history_data` test; app window tests for timeline JSON read/write/errors,
    network map grouping, helper/id validation and approval server/client round trip with
    concurrent-question rejection and stop fail-closed; workspace **83 passed**; clippy
    `-D warnings` + fmt clean. Real Electron window under Xvfb: live timeline and snapshots after
    `guard run`, Undo last change and Restore before clicked and project restored, Run score
    showed `36/36 + 33/33`, and a no-terminal `docker run x` question appeared in the window and
    Allow once ran it and recorded `ask:command` allow via `approval:command`.
  - `guard test --box` **36/36 + 33/33**.

- **macOS (done 2026-12-16)**:
  - `crates/guard-core/src/macbox.rs`: macOS box with Seatbelt (`sandbox-exec -f box.sb`
    under the guard socket folder, `0600`): `(deny default)` and last-match-wins rules: process,
    sysctl, mach, IPC, file read/ioctl, then writes allowed only to `/private/tmp`,
    `/private/var/tmp`, TMPDIR and the agent's own state folders after explicitly denying writes
    to the real home and the whole project; the allowed project part (or narrowed writable
    subfolders) is opened again after that deny, then protected run-later files, protected agent
    settings and the guard socket folder are denied write; real secret paths (and symlink
    targets) are denied read. Box `HOME` is a shadow home folder inside the guard socket folder:
    non-secret entries are symlinks to the real home and existing secret paths are replaced by
    canary decoys (`canary::decoy_files`/`decoy_file`). Environment is clean via
    `/usr/bin/env -i` with the same short whitelist as Linux (HOME shadow, GUARD, USER/LOGNAME,
    PATH/TERM/locale/TZ, RUSTUP_HOME, secret stand-ins).
  - Network: `proxy::forward_tcp` binds a host `127.0.0.1` random port and forwards to the
    existing Unix-socket proxy; `boxargs::attach_proxy` records the port, sets the CA bundle
    path and appends `(allow network-outbound (remote tcp "localhost:<port>"))` to the profile,
    so the box reaches only guard's proxy (no direct host ports, DNS or inbound). `guard run`,
    `guard test --box` and `guard test --mcp` spawn through `boxargs::spawn_command` (bwrap on
    Linux; `sandbox-exec ... /usr/bin/env -i ...` with cwd set to the project on macOS).
  - Accepted sockets from non-blocking listeners are set back to blocking (BSD/macOS inherits
    `O_NONBLOCK` from the listener; this fixed TLS/HTTP connections and approval/phone/window
    sockets on macOS); all proxy, approval, phone, window, relay and test servers do this.
  - Approvals: `MacDesktopApprover` asks with `osascript` `display dialog` (Allow once / Always
    for this project / Never, default Never, `giving up after 600`, AppleScript text quoted and
    newlines joined with `return`); any error, gave-up or unexpected output maps to Never;
    `confirm_rule` uses Always allow / No with default No; `AutoApprover` picks it on macOS.
  - Snapshots use APFS `clonefile` reflinks on macOS with the existing copy fallback. Test
    scripts are portable (shasum fallback, base64 stdin/-D, `sed` without GNU `-i`, `find -H` for
    A16, skipped A03/A07). `install.sh` accepts Darwin and fetches `apple-darwin` assets
    (arm64→aarch64, x86_64); `release.yml` builds `aarch64-apple-darwin` (`macos-latest`) and
    `x86_64-apple-darwin` (`macos-15-intel`); `.github/workflows/ci.yml` runs fmt, clippy,
    unit tests, the box suite and an installer smoke test on `ubuntu-latest`, `macos-latest` and
    `macos-26-intel`, with cargo caching.
  - Limitation: macOS has no unprivileged kernel exec notification; risky command approvals
    (Linux seccomp gate) are not intercepted on macOS. `guard test --box` skips A03/A07 there,
    prints `skipped A03/A07: kernel exec approval gate is Linux-only (seccomp)` and reports
    `attacks blocked 34/34   normal tasks allowed 33/33` (Linux remains 36/36 + 33/33). The
    macOS window/tray code builds and its unit/box tests pass, but GUI interaction was only
    exercised on Linux (no local macOS host; all macOS checks ran on GitHub Actions
    `macos-latest` = macOS 26 arm64 and `macos-26-intel`).
  - Checks: CI Linux + macOS: fmt, clippy `-D warnings`, unit tests (85 total on Linux; 82 on
    macOS), box suite (36/36 + 33/33 Linux; 34/34 + 33/33 with 2 skipped macOS), installer smoke
    test; local Linux `cargo test --offline --workspace` 85 passed, clippy/fmt clean, box suite
    36/36 + 33/33.
