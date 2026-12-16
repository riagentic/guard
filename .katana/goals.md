# Goals
- guard lets any AI agent work on a computer without fear: one small local wrapper controlling files, secrets and network.
- Step 1 delivers `guard run -- <agent>` on Linux with the box, a minimal network gate, a hash-chained record, and `guard test --box`.
- Step 2 hardens the gate (address/CIDR rules, outgoing secret scanning) and adds planted canary decoys (A11, A13, package install N06).
