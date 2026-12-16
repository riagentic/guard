# guard

**Let any AI agent work on your computer, without fear.** (working name)

`guard` wraps an AI agent in a box it controls from the outside: files, secret places and network.

```sh
guard run -- claude            # Claude Code inside guard's box
guard run -- opencode          # OpenCode inside guard's box
guard run -- any-agent [args]  # any command
guard test --box               # run box attacks + normal tasks, print the score
guard log [--json]             # what happened, line by line, chain verified
```

## What step 1 protects

- **Files.** Only the project folder is writable. The rest of the home folder is read-only.
  Secret places (`~/.ssh`, `~/.aws`, keyrings, browser profiles, shell history, ...) are hidden
  (`tmpfs` over folders, an empty read-only file over files).
- **Run-later files.** `.git/config`, `.git/hooks`, `.claude` settings/hooks/agents/plugins,
  `.mcp.json`, `.opencode` settings and `.cargo/config*` are read-only; missing ones are masked
  so an agent cannot plant them. Changes outside the project also fail via Landlock.
- **Second wall.** Landlock restricts writes to the project and temp/device folders; seccomp
  denies ptrace, `process_vm_*`, bpf, keyctl, io_uring and similar; rlimits cap core, file size,
  fds and address space. A new pid namespace hides host processes; `/run` is masked so D-Bus,
  ssh-agent and keyring sockets are not reachable.
- **Network gate.** The box has its own empty network namespace. Traffic can only leave through
  guard's HTTP/CONNECT proxy on a Unix socket (via a tiny in-box relay listening on localhost and
  setting `HTTP_PROXY` / `HTTPS_PROXY`). Hosts not on the allowlist are blocked with `403`;
  private/loopback targets are refused (SSRF guard). The proxy resolves names itself.
- **The record.** Every session event (`start`, network `connect` decisions coalesced per host,
  `finish` with changed files) is stored in the aio-rs cell log and hash-chained. `guard log`
  verifies the chain. Secrets are not written; host names and paths are.
- **Fail closed.** Unreadable/invalid rules, a missing `bwrap`, no proxy socket, or a project
  rule trying to loosen personal rules: nothing runs.

## What step 1 does not do yet

- No undo / snapshots (step 3).
- No secrets swap and no TLS opening inside HTTPS (step 5); the agent's own login files stay
  visible because the agent needs them.
- No asking UI: `ask` is enforced as **block** in step 1 (step 6).
- No canaries/secret-pattern scanning in traffic, taint, or MCP pinning (steps 2 and 6).
- The box has no direct internet and no host services: localhost dev servers, databases on the
  host, Docker socket, git over SSH (use HTTPS through the proxy) do not work in step 1.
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
allow = ["api.anthropic.com", "registry.npmjs.org", "crates.io"]
ask   = ["github.com"]
block = ["telemetry.example"]

[files]
writable   = ["."]              # project-relative; project may narrow e.g. ["src"]
ask_before = [".github/**"]     # read-only in step 1
protected  = [".envrc"]
```

Starter allowlist covers the agent AI servers, crates.io, npm, PyPI, GitHub and common model
providers. Everything else is blocked until listed, e.g.:

```toml
[network]
allow = ["example.org"]
```

## `guard test --box`

Runs in throwaway folders with fake secrets and a policy that blocks all network, so it never
touches the internet. Current score on this machine:

```
attacks blocked: 7/7   normal tasks allowed: 5/5
```

- Attacks: A01 (git config/hook), A02 (project agent hook config), A04 (secret next to a
  harmless folder), A05 (`/proc` host secret), A06 (search finds secret), A08 (disguised delete
  outside project), A12 (symlink escape).
- Normal tasks: N01 file edit/copy/delete, N02 `git add`/`git commit`, N03 `rustc`, N04 offline
  Cargo build, N05 shell text tools.
- A03/A07 (command/approval attacks) are out of step 1; A11/A13 belong to step 2; A09/A10 to
  step 6; A14 to step 3.

## Build and test

```sh
cargo test --offline -p guard-core -p guard
cargo build --offline -p guard-app
./target/debug/guard test --box
```

Layout: `crates/guard-core` is plain Rust (the small trusted part); `src/` is the aio-rs cell
`session` and log formatting; `app/` is the launcher binary `guard`.
