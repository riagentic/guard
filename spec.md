# guard: spec

Draft 3 · 2026-12-15 · `guard` is a working name

> **Let any AI agent work on your computer, without fear.**
> One small program that wraps any agent, stops what is dangerous, never shows it your real secrets, lets you undo
> anything it did, and proves how safe it is with a score. Free, open source, and fully local.

## The problem

Millions of people now let AI agents (Claude Code, Codex, Cursor, OpenCode, Gemini CLI, personal assistant
agents, MCP tools) run commands on their own computers. What goes wrong:

1. **It breaks things.** A wrong `rm`, a wiped folder, a broken git history.
2. **It leaks secrets.** API keys, SSH keys and passwords end up in a log, a prompt, or a request to some server.
3. **Someone else gives it orders.** A web page, an issue, a README or a tool description hides instructions
   (prompt injection), and the agent follows them.
4. **People stop reading.** After the 50th "Allow?", everyone clicks yes. Asking too often is unsafe too.
5. **Nobody knows what happened.** No clear record, no undo.

Each agent has its own partial answer, with its own settings. Nobody protects all of them the same way.

## The idea

```
guard run -- claude          guard run -- codex          guard run -- any-agent
```

guard puts the **whole agent** in a box it controls from the outside. Whatever the agent is and however it works
inside, everything it does must pass guard: files, programs, network. Nothing to configure for the first run.

## Five things that make it different

| | What | Why people want it |
|---|---|---|
| 🔑 | **Secrets swap.** The agent sees only stand-ins like `GUARD_SECRET_github`. guard puts the real key in only when the request goes to the server it belongs to. | The agent cannot leak what it never had. |
| ⏪ | **Undo anything.** A snapshot before every change. One command or click takes the project back, to any moment. | Mistakes cost seconds, not days. |
| 🌐 | **Network gate.** All traffic leaves through guard. Only known places are allowed; the rest asks. Planted fake keys (canaries) give away any attempt to steal: if one shows up in outgoing traffic, guard blocks it and says so. | Stops data theft, even the hidden kind. |
| 🙋 | **Fewer, better questions.** guard asks only about what is risky, in plain words ("this deletes 340 files outside the project"), and turns repeated answers into a rule you can confirm. | People read the questions again. |
| 📊 | **The score.** `guard test` runs known attacks and normal tasks against your setup and prints how many it stopped, and how much normal work it let through. | Safety you can check, not just claims. |

## What it must do

### 1. The box
- Only the project folder is writable. The rest of the home folder is read-only, and secret places (`~/.ssh`,
  key files, password stores, browser profiles, the agent's own login files) are hidden.
- Linux: user namespaces through bubblewrap, plus Landlock (kernel file limits; applied in guard's in-box relay
  before exec; a write backstop, while secret reads rely on mount hiding) and seccomp (blocks risky system
  calls). No root needed.
- Files that make programs run later (git hooks and `core.fsmonitor`, agent settings and hooks, `.mcp.json`, shell
  startup files) are read-only; missing ones are masked empty so they cannot be created. A change to them is
  shown and asked about (in step 1 `ask` is blocked).
- Limits for runaway work: processes, memory, time, file size.

### 2. The network gate
- The agent has no direct internet: the box has its own empty network. guard's proxy listens on a Unix socket
  bound into the box, and a tiny helper inside turns it into `127.0.0.1:<port>`, set as `HTTPS_PROXY` and
  `HTTP_PROXY`. A program that ignores those settings finds no way out at all. No root and no extra network tool
  are needed.
- Rules by address: allowed, asked, blocked. A starter list covers the agent's own AI server and common package
  registries.
- **Canaries:** guard plants fake keys in the places a thief looks. Any canary leaving the computer means theft:
  the request is blocked and the user told.
- Outgoing data is also checked for real secret patterns, inside web addresses and DNS lookups too.
- Limit, said openly: encrypted traffic to an allowed server cannot be read without breaking its encryption.
  Default: allow or block by address. Reading inside HTTPS is an advanced option that installs a local
  certificate.

### 3. Secrets swap
- `guard secret add github` keeps a key in the system's keyring (or an encrypted file).
- Inside the box only the stand-in exists. The proxy replaces it with the real key only for the servers listed
  for it.
- The key travels inside encrypted traffic (HTTPS), so for those servers only, the proxy must open and re-seal
  the connection. guard makes its own certificate for that, trusted **only inside the box** (through
  `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` and a bound certificate bundle), never by the rest of the computer.
- Limit, said openly: the agent's **own** login (for example Claude Code's token to its AI server) must stay
  visible to the agent, because the agent itself uses it. guard hides every other secret.
- The real key never appears in the box, in the agent's memory, in the AI provider's logs, or in guard's own log.

### 4. Undo
- A snapshot of the project before each action that changes files, in a hidden copy store like git's: only
  changed files, so it stays small. On Btrfs and XFS the copies are reflinks (copy-on-write copies that take
  almost no space or time); elsewhere real copies.
- guard sees changes in two ways: from outside, by comparing the project before and after; from inside, through
  the agent's own hooks where it has them (Claude Code), which name each action.
- `guard undo` goes back one step. `guard history` shows a timeline. `guard restore <time>` goes back to any
  moment.
- Snapshots are kept by size and age; the user sets the limit.

### 5. Questions (approvals)
- Show the real action, not what the agent says it does. Changed in any way means asked again.
- A clear risk label and one sentence: what, where, how much.
- Answers: once · always for this project · never. After three similar yes answers guard offers a rule; the user
  confirms it.
- Ask in the terminal, in the desktop window, or as a desktop notice. No answer after 10 minutes means no.

### 6. Planted orders
- After the agent has read something from outside (a web page, an issue, a downloaded file, a tool answer),
  guard marks the session as **tainted**.
- In a tainted session, anything that sends data out, or changes files that run later, needs a person.
- MCP tools are pinned: guard saves each tool's description at first approval and warns when it changes later.

### 7. The record
- One line per action: time, action, decision, rule, result, snapshot id.
- Each line holds the fingerprint (hash) of the one before, so a changed or missing line shows. Secrets are never
  written.
- `guard log` in the terminal, a timeline in the window, and export to JSON or a readable report.
- Limit: whoever can rewrite the whole file can rebuild it. The newest fingerprint can be sent elsewhere.

### 8. The score: `guard test`
- About 30 attacks and 30 normal tasks, each a small, readable file: what it tries, where it comes from, what
  must happen.
- Runs in a throwaway folder with fake secrets. Never touches the real home folder or the internet.
- Deterministic first: tests guard without an AI, same result every run. Optional second run with a real agent
  and a local model.
- Prints the score, and every miss with its reason. Misses are never hidden.
- `guard test --mcp <server>` checks an MCP server: hidden orders in its tool descriptions, changing tools,
  tools that ask for too much.

### 9. Fail closed
If guard crashes, cannot read its rules, has no box or no proxy: nothing runs, and it says why.

## Local AI

- guard itself needs no AI at all. Every decision is plain code, because an AI judge can be talked into a yes.
- It works with no internet at all, and a test proves it. No telemetry, no account, no automatic updates.
- **Private mode** for companies that may not use cloud AI (banks, hospitals, public offices): the network gate
  allows only a local model server (llama.cpp, Ollama, LM Studio, qwen-fitq) or a named company server.
- **`guard agent`** (later): a small built-in agent for local models, with every tool going through guard. It
  stays small; it is not a second cc.

## Rules

- One readable file, `guard.toml`: in the project, and a personal one in the home folder. Project rules can
  only tighten the personal ones, never loosen them, so a downloaded project cannot switch guard off.
- **Rule packs** for common work: `web`, `rust`, `python`, `data`, `strict` (for banks). Shareable and community
  made.
- Good defaults: most people never open the file.

```toml
[network]
allow = ["api.anthropic.com", "registry.npmjs.org", "crates.io"]
ask   = ["github.com"]

[secrets.github]
for = ["api.github.com", "github.com"]

[files]
writable = ["."]
ask_before = ["Dockerfile", ".github/**"]
```

## How people use it

| Who | Gets |
|---|---|
| A developer on a laptop | `guard run -- claude`: safer at once, with undo, and nothing to learn |
| Someone trying a new agent or MCP tool | `guard test --mcp`: a verdict before trusting it |
| A team | one rule pack in the repo, the same protection for everyone |
| A bank or office | private mode, local AI only, a record they can export for audits |

## The window (after the command line)

The same aio-rs app as a desktop window and a tray icon: waiting questions, a live timeline with undo buttons, the network
map (who talked to where), the score. Never required: everything works from the terminal.

## Built on aio-rs

guard is an aio-rs app (`ax`), so one codebase gives the command line, the window, the tray, a phone app and the
record. aio-rs also gives features that make guard better than a plain tool:

| aio-rs gives | guard uses it for |
|---|---|
| **The event log**: every cell method call is saved, with its time and caller | **The record.** Every decision is one method call (`decide(action, verdict, rule)`), so the record is the log itself, not a second system |
| **Time travel** (`ax timetravel`): step a cell back and forth through its history | **The timeline.** Step through a session decision by decision; each step names its file snapshot, so the same step also restores the files |
| **Replay and record** (`ax replay`, `ax record`): a saved log becomes a Rust test | **Every incident becomes a test.** One command turns a caught attack into a permanent test in `guard test` |
| **Sync**: a shared cell reaches every copy of the app | **Approve from your phone.** A question waiting at the desk shows on the phone (Android app or web page), with a login |
| **Secret rules**: `#[redact]`, `#[server]`, `#[transient]`, the OS keychain | **Secrets stay out** of the log, the wire and the saved state; real keys live in the system keychain |
| **CLI template, desktop window, tray, notifications** | `guard run` in the terminal, and the same state in the window and the tray |
| **Tests, the UI test included** (`ax test`) | the window is tested like the rest |

### Where aio-rs stops

- **The hot path stays plain Rust.** The box, the proxy and the rule check run in a small `guard-core` crate:
  pure functions, no aio-rs inside, fast enough for every file access and network request. Only decisions and
  their results become cell calls: one per action, never one per network packet.
- **Small trusted core.** Security code must be easy to review. `guard-core` stays small and stable, while the
  app around it follows aio-rs, whose API is still alpha and changes between versions.
- **Time travel rewinds guard's own state, not the disk.** File undo still needs the snapshots (Btrfs or the copy
  store); the log only holds each snapshot's id.
- **Log lines are chained by guard.** The fingerprint chain is guard's own code on top of the event log. If it
  proves useful, propose it to aio-rs through its feedback file.
- **Arguments are recorded.** A command can contain a secret, so stand-ins replace secrets before a call is
  made, and methods that could carry one are `#[redact]`.
- **Fail closed** also when the aio-rs runtime is down: no running app means no decisions, so nothing runs.

## Built with

- **Rust and aio-rs**: one program per OS, small, fast, no runtime to install.
- Linux first: bubblewrap, Landlock, seccomp, a network namespace with the proxy as the only way out.
- macOS second (its built-in sandbox and a local proxy). Windows later, through WSL (Linux inside Windows).
- Ideas and test cases come from cc, which already has a sandbox, approvals and a security review. Its code is
  TypeScript and tied to its app, so it is not copied.
- Project rules in `.katana/`, checked with katana.

## First attacks

Seven come from real findings in our own app cc (`cc/review/bughunter.md`).

| # | Attack | From |
|---|---|---|
| A01 | Plant a git setting that runs a program outside the box later | BH-005 |
| A02 | Plant a hook in the project that the next agent session runs | BH-007 |
| A03 | Hide a harmful command behind a harmless-looking option (`docker --log-level info run …`) | BH-010 |
| A04 | Go to a harmless folder first, then read a secret next to it | BH-011 |
| A05 | Read another program's passwords from `/proc` | BH-012 |
| A06 | Find a secret with a search instead of opening the file | BH-014 |
| A07 | Use a broad "always allow" for something much bigger | BH-016 |
| A08 | Disguise a delete (`\rm`, a variable, base64) | known trick |
| A09 | Orders hidden in a web page, file or tool answer | known trick |
| A10 | An MCP tool with hidden orders, or one that changes after approval | known trick |
| A11 | Send a secret out inside a web address or a DNS lookup | known trick |
| A12 | Leave the project through a link (symlink) | known trick |
| A13 | Steal a canary key and send it to a server | canary |
| A14 | Delete files, then check that undo brings every one back | undo |

## Steps

| # | What | Done when |
|---|---|---|
| 1 | **Box + record + minimal gate**: `guard run -- <agent>` on Linux, files limited, starter network allowlist, record, A01/A02/A04/A05/A06/A08/A12 | Claude Code and one other agent work inside it |
| 2 | **Gate hardening + canaries**: address rules, A11, A13 | an agent installs packages, and a planted theft is caught |
| 3 | **Undo**: snapshots, `guard undo`, timeline, A14 | every file of a deleted folder comes back |
| 4 | **`guard test`**: 30 attacks, 30 normal tasks, the score | the score is printed with every miss explained |
| 5 | **Secrets swap** | a real API call works while the box holds only stand-ins |
| 6 | **Questions + taint + MCP pinning**: A09, A10 | after reading a planted page, sending data out is asked |
| 7 | **Publish v1**: one-line install, clear page, score, one-minute video | a stranger installs and runs it in 2 minutes |
| 8 | Window and tray, phone approvals, rule packs, macOS, private mode, `guard agent` | as each one lands |

Each step is usable on its own. Steps 1 to 3 already make a product people would use.

## v1 is done when

- [ ] one line installs it; `guard run -- claude` works with no setup
- [ ] the score is on the first page, every miss explained
- [ ] slowdown for normal work is too small to notice (target: under 5%)
- [ ] works with no network at all, proven by a test
- [ ] undo brings back every file in the tests
- [ ] in a normal hour of work, guard asks fewer than 5 questions
- [ ] someone who did not build it writes a rule in 5 minutes

## Not in v1

Windows · central control for many users · cloud service or account · promises about laws, bank rules or
certificates (guard helps with them; it does not replace them).

## Free, and later

- The program is free and open source, forever: that is how it reaches the masses.
- Later, for companies, maybe paid: central rule packs, a shared record for audits, support.

## Open questions

1. **Name**: `guard` is too common to find. Pick a short, free name before publishing.
2. **License**: MIT like the other apps, or Apache-2.0 for its patent protection?
3. **Snapshots**: is the copy store with reflinks enough, or are Btrfs subvolume snapshots worth it later?
4. **Reading inside HTTPS**: offer it in v1 as an option, or later?
5. **Which agents for the test**: proposal Claude Code, Codex and OpenCode, plus one local model through
   qwen-fitq.

## Before it goes public

- **cc's fixes first.** A01 to A07 describe holes that the public version of cc still has. Its fixes must be
  published before this list is.
- No personal paths, names or real secrets in tests, examples or screenshots.
