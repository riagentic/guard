# Security
- Fail closed: bad rules, missing bwrap, proxy failure, Landlock unavailable, oversized request body, snapshot failure -> nothing runs or request blocked.
- Project `guard.toml` may only tighten personal rules; any attempt to loosen is refused. CIDR/address rules follow the same rule.
- `ask` has no UI yet and is enforced as block.
- Real secrets (`~/.ssh`, keys, keyrings, browser profiles) stay on host and are replaced inside the box by read-only canary decoy files; only the agent's own login stays visible.
- Run-later files (git config/hooks, agent settings/hooks, `.mcp.json`, `.cargo/config*`) are read-only; missing ones are masked and host placeholders cleaned after the run.
- Landlock allows writes only to the project, allowed agent state dirs and temp/dev dirs; symlinks out are denied.
- Proxy validates/normalizes hosts before logging, scans hostname/URL/headers/plain-HTTP body/initial CONNECT bytes (and percent-decoded forms) for canary tokens and real secret patterns before DNS resolution or connection; resolved block/ask address rules override host allow; private/loopback targets need an explicit literal/CIDR allow; hostnames containing a secret are logged as `<redacted>`.
- Secrets are never written to the record; arguments are host names and paths only. Encrypted HTTPS bodies to allowed hosts cannot be inspected until step 5.
- Snapshot store lives outside the project under app data (0700/0600); the boxed agent sees home read-only and can neither change nor delete it; it is locked while indexed/mutated. Restore validates every manifest path and object hash before changing the project, refuses symlink-parent traversal, and never follows symlinks while removing. Snapshot retention/project limits can only tighten; failures fail closed before running or before partial restore.
