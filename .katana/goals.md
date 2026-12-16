# Goals
- guard lets any AI agent work on a computer without fear: one small local wrapper controlling files, secrets and network.
- Step 1 delivers `guard run -- <agent>` on Linux with the box, a minimal network gate, a hash-chained record, and `guard test --box`.
- Step 2 hardens the gate (address/CIDR rules, outgoing secret scanning) and adds planted canary decoys (A11, A13, package install N06).
- Step 3 adds project snapshots, `guard undo`, `guard history`, `guard restore` and A14 (every file of a deleted folder comes back).
- Step 4 adds `guard test` with 30 attacks, 30 normal tasks, readable case files and a score that explains every miss.
- Step 5 adds secrets swap: encrypted store, `guard secret`, in-box stand-ins, TLS opening only for listed secret hosts with a CA trusted only inside the box.
- Step 6 adds approval questions (once/always for this project/never, exact rules, 10-minute timeout, 3-yes confirmation), taint after external reads, risky-command approvals via seccomp user notification, MCP checks/pinning (`guard test --mcp`), and a clean box environment.
- Step 7 makes v1 publishable: one-line installer + release workflow, landing page, one-minute demo video, measured v1 checks (offline run+undo, zero normal questions, documented rule, <5% slowdown) and N32.
- Step 8 (after v1): rule packs, private mode, desktop and phone approvals, `guard agent`, desktop window/tray with live record/snapshots/network/score and window approvals, and macOS support (Seatbelt box, shadow home, osascript approvals, APFS snapshot reflinks, darwin installer/release).
