# Security
- Fail closed: bad rules, missing bwrap, proxy failure, Landlock unavailable -> nothing runs.
- Project `guard.toml` may only tighten personal rules; any attempt to loosen is refused.
- `ask` has no UI in step 1 and is enforced as block.
- Secrets (`~/.ssh`, keys, keyrings, browser profiles) are hidden by mounts; only the agent's own login stays visible.
- Run-later files (git config/hooks, agent settings/hooks, `.mcp.json`, `.cargo/config*`) are read-only; missing ones are masked and host placeholders cleaned after the run.
- Landlock allows writes only to the project, allowed agent state dirs and temp/dev dirs; symlinks out are denied.
- Proxy validates/normalizes hosts before logging, resolves names itself, and refuses private/loopback/link-local targets unless an exact literal allow entry names them.
- Secrets are never written to the record; arguments are host names and paths only.
