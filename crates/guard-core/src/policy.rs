//! guard.toml -> rules. `decide` is allow | ask | block.
//!
//! Project rules may only tighten personal rules. A project file that tries to
//! loosen them is refused (fail closed), never silently ignored.

use crate::snapshot::{SnapshotLimits, parse_size};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;

pub const DEFAULT_ALLOW: &[&str] = &[
    "api.anthropic.com",
    "claude.ai",
    "console.anthropic.com",
    "api.openai.com",
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
    "pypi.org",
    "files.pythonhosted.org",
    "github.com",
    "api.github.com",
    "codeload.github.com",
    "raw.githubusercontent.com",
    // OpenCode and local/private model servers
    "openrouter.ai",
    "api.deepseek.com",
    "generativelanguage.googleapis.com",
];

/// Files that make programs run later. They are read-only inside the box.
pub const DEFAULT_PROTECTED: &[&str] = &[
    ".git/config",
    ".git/hooks",
    ".mcp.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/hooks",
    ".claude/agents",
    ".claude/commands",
    ".claude/skills",
    ".claude/plugins",
    ".opencode/opencode.json",
    ".opencode/opencode.jsonc",
    ".opencode/AGENTS.md",
    ".opencode/plugin",
    ".opencode/agent",
    ".opencode/command",
    ".envrc",
    ".cargo/config",
    ".cargo/config.toml",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Ask,
    Block,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::Ask => "ask",
            Verdict::Block => "block",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub verdict: Verdict,
    pub rule: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretRule {
    pub for_hosts: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Network(String),
    FileWrite(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    allow: Vec<String>,
    ask: Vec<String>,
    block: Vec<String>,
    writable: Vec<String>,
    protected: Vec<String>,
    snapshot_limits: SnapshotLimits,
    secrets: BTreeMap<String, SecretRule>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            allow: DEFAULT_ALLOW.iter().map(|s| s.to_string()).collect(),
            ask: Vec::new(),
            block: Vec::new(),
            writable: vec![".".into()],
            protected: DEFAULT_PROTECTED.iter().map(|s| s.to_string()).collect(),
            snapshot_limits: SnapshotLimits::default(),
            secrets: BTreeMap::new(),
        }
    }
}

impl Policy {
    /// A strict policy allowing only the literal loopback address. Used by
    /// the local gate tests so no other host (and no DNS) is ever reachable.
    pub fn loopback_only() -> Self {
        Self {
            allow: vec!["127.0.0.1".into()],
            ask: Vec::new(),
            block: Vec::new(),
            writable: vec![".".into()],
            protected: DEFAULT_PROTECTED.iter().map(|s| s.to_string()).collect(),
            snapshot_limits: SnapshotLimits::default(),
            secrets: BTreeMap::new(),
        }
    }

    pub fn allow(&self) -> &[String] {
        &self.allow
    }

    pub fn ask(&self) -> &[String] {
        &self.ask
    }

    pub fn block(&self) -> &[String] {
        &self.block
    }

    pub fn writable(&self) -> &[String] {
        &self.writable
    }

    pub fn protected(&self) -> &[String] {
        &self.protected
    }

    pub fn snapshot_limits(&self) -> SnapshotLimits {
        self.snapshot_limits
    }

    pub fn secret_rules(&self) -> &BTreeMap<String, SecretRule> {
        &self.secrets
    }

    /// Load defaults, then personal (may widen), then project (may only
    /// tighten). Missing files are fine; a file that cannot be read or parsed
    /// is an error (fail closed).
    pub fn load(personal: Option<&Path>, project: Option<&Path>) -> Result<Self, PolicyError> {
        let mut p = Policy::default();
        if let Some(path) = personal
            && path.exists()
        {
            let cfg = read_config(path)?;
            p.apply_personal(cfg, path)?;
        }
        if let Some(path) = project
            && path.exists()
        {
            let cfg = read_config(path)?;
            p.apply_project(cfg, path)?;
        }
        Ok(p)
    }

    pub fn load_standard(home: &Path, project: &Path) -> Result<Self, PolicyError> {
        let personal = home.join("guard.toml");
        let project_cfg = project.join("guard.toml");
        Self::load(Some(&personal), Some(&project_cfg))
    }

    fn apply_personal(&mut self, cfg: ConfigFile, path: &Path) -> Result<(), PolicyError> {
        if let Some(net) = cfg.network {
            for h in net.allow.unwrap_or_default() {
                let pat = normalize_pattern(&h).map_err(|e| err(path, &e))?;
                if pat == "*" {
                    return Err(err(path, "wildcard allow \"*\" is refused; list hosts"));
                }
                if !self.allow.contains(&pat) {
                    self.allow.push(pat);
                }
            }
            for h in net.ask.unwrap_or_default() {
                let pat = normalize_pattern(&h).map_err(|e| err(path, &e))?;
                if !self.ask.contains(&pat) {
                    self.ask.push(pat);
                }
            }
            for h in net.block.unwrap_or_default() {
                let pat = normalize_pattern(&h).map_err(|e| err(path, &e))?;
                if !self.block.contains(&pat) {
                    self.block.push(pat);
                }
            }
        }
        if let Some(files) = cfg.files {
            for w in files.writable.unwrap_or_default() {
                let w = normalize_rel(&w).map_err(|e| err(path, &e))?;
                if !self.writable.contains(&w) {
                    self.writable.push(w);
                }
            }
            for pat in files.ask_before.unwrap_or_default() {
                let pat = normalize_rel_pattern(&pat).map_err(|e| err(path, &e))?;
                if !self.protected.contains(&pat) {
                    self.protected.push(pat);
                }
            }
            for pat in files.protected.unwrap_or_default() {
                let pat = normalize_rel_pattern(&pat).map_err(|e| err(path, &e))?;
                if !self.protected.contains(&pat) {
                    self.protected.push(pat);
                }
            }
        }
        if let Some(snap) = cfg.snapshots {
            if let Some(v) = snap.max_size {
                self.snapshot_limits.max_bytes = v.parse(path)?;
            }
            if let Some(days) = snap.keep_days {
                if days == 0 {
                    return Err(err(path, "snapshots.keep_days must be at least 1"));
                }
                self.snapshot_limits.keep_days = days;
            }
        }
        if let Some(secrets) = cfg.secrets {
            for (name, sec) in secrets {
                if !crate::secrets::valid_name(&name) {
                    return Err(err(path, &format!("invalid secret name \"{name}\"")));
                }
                let raw = sec
                    .for_hosts
                    .ok_or_else(|| err(path, &format!("secrets.{name}: missing for = [...]")))?;
                if raw.is_empty() {
                    return Err(err(path, &format!("secrets.{name}: for cannot be empty")));
                }
                let mut hosts = Vec::new();
                for h in raw {
                    let p = normalize_pattern(&h).map_err(|e| err(path, &e))?;
                    if p == "*" {
                        return Err(err(
                            path,
                            &format!("secrets.{name}: wildcard \"*\" is refused; list servers"),
                        ));
                    }
                    if !hosts.contains(&p) {
                        hosts.push(p);
                    }
                }
                self.secrets.insert(name, SecretRule { for_hosts: hosts });
            }
        }
        Ok(())
    }

    fn apply_project(&mut self, cfg: ConfigFile, path: &Path) -> Result<(), PolicyError> {
        if let Some(net) = cfg.network {
            let existing_allow = self.allow.clone();
            for h in net.allow.unwrap_or_default() {
                let pat = normalize_pattern(&h).map_err(|e| err(path, &e))?;
                if pat == "*" || !existing_allow.iter().any(|a| covers(a, &pat)) {
                    return Err(err(
                        path,
                        &format!("project cannot loosen personal network allow with \"{h}\""),
                    ));
                }
            }
            for h in net.ask.unwrap_or_default() {
                let pat = normalize_pattern(&h).map_err(|e| err(path, &e))?;
                if !self.ask.contains(&pat) {
                    self.ask.push(pat);
                }
            }
            for h in net.block.unwrap_or_default() {
                let pat = normalize_pattern(&h).map_err(|e| err(path, &e))?;
                if !self.block.contains(&pat) {
                    self.block.push(pat);
                }
            }
        }
        if let Some(files) = cfg.files {
            let existing_writable = self.writable.clone();
            let ask_before = files.ask_before.unwrap_or_default();
            if let Some(list) = files.writable {
                let mut narrowed = Vec::new();
                for w in list {
                    let w = normalize_rel(&w).map_err(|e| err(path, &e))?;
                    if !existing_writable
                        .iter()
                        .any(|base| writable_covers(base, &w))
                    {
                        return Err(err(
                            path,
                            &format!("project cannot loosen personal writable path with \"{w}\""),
                        ));
                    }
                    if !narrowed.contains(&w) {
                        narrowed.push(w);
                    }
                }
                if !narrowed.is_empty() {
                    self.writable = narrowed;
                }
            }
            for pat in ask_before {
                let pat = normalize_rel_pattern(&pat).map_err(|e| err(path, &e))?;
                if !self.protected.contains(&pat) {
                    self.protected.push(pat);
                }
            }
            for pat in files.protected.unwrap_or_default() {
                let pat = normalize_rel_pattern(&pat).map_err(|e| err(path, &e))?;
                if !self.protected.contains(&pat) {
                    self.protected.push(pat);
                }
            }
        }
        if let Some(snap) = cfg.snapshots {
            if let Some(v) = snap.max_size {
                let bytes = v.parse(path)?;
                if bytes > self.snapshot_limits.max_bytes {
                    return Err(err(path, "project cannot loosen snapshots.max_size"));
                }
                self.snapshot_limits.max_bytes = bytes;
            }
            if let Some(days) = snap.keep_days {
                if days == 0 {
                    return Err(err(path, "snapshots.keep_days must be at least 1"));
                }
                if days > self.snapshot_limits.keep_days {
                    return Err(err(path, "project cannot loosen snapshots.keep_days"));
                }
                self.snapshot_limits.keep_days = days;
            }
        }
        if let Some(secrets) = cfg.secrets {
            for (name, sec) in secrets {
                let Some(existing) = self.secrets.get(&name).cloned() else {
                    return Err(err(
                        path,
                        &format!(
                            "project cannot define secret \"{name}\"; add it to personal guard.toml"
                        ),
                    ));
                };
                let raw = sec
                    .for_hosts
                    .ok_or_else(|| err(path, &format!("secrets.{name}: missing for = [...]")))?;
                let mut narrowed = Vec::new();
                for h in raw {
                    let p = normalize_pattern(&h).map_err(|e| err(path, &e))?;
                    if p == "*" || !existing.for_hosts.iter().any(|base| covers(base, &p)) {
                        return Err(err(
                            path,
                            &format!(
                                "project cannot loosen personal secret \"{name}\" hosts with \"{h}\""
                            ),
                        ));
                    }
                    if !narrowed.contains(&p) {
                        narrowed.push(p);
                    }
                }
                self.secrets.insert(
                    name,
                    SecretRule {
                        for_hosts: narrowed,
                    },
                );
            }
        }
        Ok(())
    }

    pub fn decide(&self, action: &Action) -> Decision {
        match action {
            Action::Network(host) => self.decide_network(host),
            Action::FileWrite(rel) => self.decide_write(rel),
        }
    }

    pub fn decide_network(&self, host: &str) -> Decision {
        let host = match normalize_host(host) {
            Ok(h) => h,
            Err(e) => {
                return Decision {
                    verdict: Verdict::Block,
                    rule: format!("invalid-host: {e}"),
                };
            }
        };
        if let Some(p) = self.block.iter().find(|p| matches_pattern(p, &host)) {
            return Decision {
                verdict: Verdict::Block,
                rule: format!("block:{p}"),
            };
        }
        if let Some(p) = self.ask.iter().find(|p| matches_pattern(p, &host)) {
            return Decision {
                verdict: Verdict::Ask,
                rule: format!("ask:{p}"),
            };
        }
        if let Some(p) = self.allow.iter().find(|p| matches_pattern(p, &host)) {
            return Decision {
                verdict: Verdict::Allow,
                rule: format!("allow:{p}"),
            };
        }
        Decision {
            verdict: Verdict::Block,
            rule: "default:block".into(),
        }
    }

    pub fn decide_write(&self, rel: &str) -> Decision {
        let rel = match normalize_rel(rel) {
            Ok(r) => r,
            Err(e) => {
                return Decision {
                    verdict: Verdict::Block,
                    rule: format!("invalid-path: {e}"),
                };
            }
        };
        if let Some(p) = self.protected.iter().find(|p| matches_rel_pattern(p, &rel)) {
            return Decision {
                verdict: Verdict::Ask,
                rule: format!("ask_before:{p}"),
            };
        }
        if self.writable.iter().any(|w| rel_under(&rel, w)) {
            return Decision {
                verdict: Verdict::Allow,
                rule: "writable:.".into(),
            };
        }
        Decision {
            verdict: Verdict::Block,
            rule: "outside-writable".into(),
        }
    }

    /// True when the host was matched by an exact or explicit CIDR allow entry
    /// (never a wildcard). Used to let explicit literal-IP exceptions (e.g. a
    /// local test server) through the SSRF guard; wildcards never bypass it.
    /// Return a policy whose project mount is read-only (used by
    /// `guard test --mcp` so an untrusted MCP server cannot change the project).
    pub fn with_read_only_project(mut self) -> Self {
        self.writable.clear();
        self
    }

    pub fn allowed_exact(&self, host: &str) -> bool {
        let host = match normalize_host(host) {
            Ok(h) => h,
            Err(_) => return false,
        };
        self.allow
            .iter()
            .any(|p| !p.contains('*') && matches_pattern(p, &host))
            && !self.block.iter().any(|p| matches_pattern(p, &host))
            && !self.ask.iter().any(|p| matches_pattern(p, &host))
    }

    /// True when an exact (or explicit CIDR) allow entry names this host,
    /// ignoring ask rules that are handled by approval. Used only for the
    /// literal-IP exception to the SSRF guard.
    pub fn explicitly_allowed(&self, host: &str) -> bool {
        let host = match normalize_host(host) {
            Ok(h) => h,
            Err(_) => return false,
        };
        self.allow
            .iter()
            .any(|p| !p.contains('*') && matches_pattern(p, &host))
    }

    /// A block/ask rule matching a resolved IP address overrides a host allow.
    pub fn decide_address(&self, ip: IpAddr) -> Option<Decision> {
        let host = ip.to_string();
        if let Some(p) = self.block.iter().find(|p| matches_pattern(p, &host)) {
            return Some(Decision {
                verdict: Verdict::Block,
                rule: format!("block:{p}"),
            });
        }
        if let Some(p) = self.ask.iter().find(|p| matches_pattern(p, &host)) {
            return Some(Decision {
                verdict: Verdict::Ask,
                rule: format!("ask:{p}"),
            });
        }
        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyError(pub String);

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PolicyError {}

fn err(path: &Path, msg: &str) -> PolicyError {
    PolicyError(format!("{}: {msg}", path.display()))
}

#[derive(Debug, Default, Deserialize)]
struct ConfigFile {
    #[serde(default)]
    network: Option<NetworkSection>,
    #[serde(default)]
    files: Option<FilesSection>,
    #[serde(default)]
    snapshots: Option<SnapshotsSection>,
    #[serde(default)]
    secrets: Option<BTreeMap<String, SecretSection>>,
}

#[derive(Debug, Default, Deserialize)]
struct NetworkSection {
    #[serde(default)]
    allow: Option<Vec<String>>,
    #[serde(default)]
    ask: Option<Vec<String>>,
    #[serde(default)]
    block: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
struct FilesSection {
    #[serde(default)]
    writable: Option<Vec<String>>,
    #[serde(default)]
    ask_before: Option<Vec<String>>,
    #[serde(default)]
    protected: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
struct SecretSection {
    #[serde(default, rename = "for")]
    for_hosts: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
struct SnapshotsSection {
    #[serde(default)]
    max_size: Option<SizeValue>,
    #[serde(default)]
    keep_days: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SizeValue {
    Text(String),
    Number(u64),
}

impl SizeValue {
    fn parse(&self, path: &Path) -> Result<u64, PolicyError> {
        match self {
            SizeValue::Text(s) => {
                parse_size(s).map_err(|e| err(path, &format!("snapshots.max_size: {e}")))
            }
            SizeValue::Number(n) => Ok(*n),
        }
    }
}

fn read_config(path: &Path) -> Result<ConfigFile, PolicyError> {
    let text =
        std::fs::read_to_string(path).map_err(|e| err(path, &format!("cannot read rules: {e}")))?;
    toml::from_str(&text).map_err(|e| err(path, &format!("bad rules: {e}")))
}

pub fn normalize_host(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty host".into());
    }
    if s.len() > 253 {
        return Err("host too long".into());
    }
    let unbracketed = s
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(s);
    if let Ok(ip) = IpAddr::from_str(unbracketed) {
        return Ok(ip.to_string().to_lowercase());
    }
    let s = s.strip_suffix('.').unwrap_or(s).to_ascii_lowercase();
    if s.is_empty() || s.contains("..") || s.starts_with('.') || s.ends_with('.') {
        return Err(format!("invalid host \"{raw}\""));
    }
    for label in s.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid host \"{raw}\""));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("invalid host \"{raw}\""));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!("invalid host \"{raw}\""));
        }
    }
    Ok(s)
}

fn normalize_pattern(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s == "*" {
        return Ok("*".into());
    }
    if let Some((base, prefix_s)) = s.split_once('/') {
        let base = base
            .strip_prefix('[')
            .and_then(|x| x.strip_suffix(']'))
            .unwrap_or(base);
        let ip: IpAddr = base
            .parse()
            .map_err(|_| format!("invalid network address \"{raw}\""))?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let prefix: u8 = prefix_s
            .parse()
            .map_err(|_| format!("invalid network prefix \"{raw}\""))?;
        if prefix > max {
            return Err(format!("invalid network prefix \"{raw}\""));
        }
        if prefix == 0 {
            return Ok("*".into());
        }
        return Ok(format!("{}/{}", ip.to_string().to_lowercase(), prefix));
    }
    if let Some(rest) = s.strip_prefix("*.") {
        let host = normalize_host(rest)?;
        if host.parse::<IpAddr>().is_ok() || host == "localhost" {
            return Err(format!("invalid wildcard host \"{raw}\""));
        }
        return Ok(format!("*.{host}"));
    }
    normalize_host(s)
}

fn parse_cidr(pattern: &str) -> Option<(IpAddr, u8)> {
    let (base, prefix_s) = pattern.split_once('/')?;
    let ip: IpAddr = base.parse().ok()?;
    let prefix: u8 = prefix_s.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if prefix == 0 || prefix > max {
        return None;
    }
    Some((ip, prefix))
}

fn ip_in_cidr(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            let mask = if prefix == 32 {
                u32::MAX
            } else if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(ip) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            let mask = if prefix == 128 {
                u128::MAX
            } else if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(ip) & mask) == (u128::from(net) & mask)
        }
        _ => false,
    }
}

pub fn host_pattern_matches(pattern: &str, host: &str) -> bool {
    let Ok(host) = normalize_host(host) else {
        return false;
    };
    matches_pattern(pattern, &host)
}

fn matches_pattern(pattern: &str, host: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return host.len() > suffix.len() + 1
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.';
    }
    if pattern.contains('/') {
        if let (Some((net, prefix)), Ok(ip)) = (parse_cidr(pattern), host.parse::<IpAddr>()) {
            return ip_in_cidr(ip, net, prefix);
        }
        return false;
    }
    pattern == host
}

/// Does `broad` allow everything `narrow` (a project allow pattern) asks for?
fn covers(broad: &str, narrow: &str) -> bool {
    if broad == "*" || broad == narrow {
        return true;
    }
    if let Some(suffix) = broad.strip_prefix("*.") {
        if let Some(ns) = narrow.strip_prefix("*.") {
            return ns == suffix || ns.ends_with(&format!(".{suffix}"));
        }
        return narrow.len() > suffix.len() + 1
            && narrow.ends_with(suffix)
            && narrow.as_bytes()[narrow.len() - suffix.len() - 1] == b'.';
    }
    if let Some((bnet, bpre)) = parse_cidr(broad) {
        if let Some((nnet, npre)) = parse_cidr(narrow) {
            return npre >= bpre && ip_in_cidr(nnet, bnet, bpre);
        }
        if let Ok(nip) = narrow.parse::<IpAddr>() {
            return ip_in_cidr(nip, bnet, bpre);
        }
    }
    false
}

fn normalize_rel(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('/') || s.contains('\0') {
        return Err(format!("invalid writable path \"{raw}\""));
    }
    let mut parts = Vec::new();
    for c in s.split('/') {
        match c {
            "" | "." => {}
            ".." => return Err(format!("writable path escapes the project: \"{raw}\"")),
            x => parts.push(x),
        }
    }
    if parts.is_empty() {
        Ok(".".into())
    } else {
        Ok(parts.join("/"))
    }
}

fn normalize_rel_pattern(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('/') || s.contains('\0') || s.contains("..") {
        return Err(format!("invalid protected path \"{raw}\""));
    }
    let s = s.strip_prefix("./").unwrap_or(s);
    Ok(s.trim_end_matches('/').to_string())
}

fn rel_under(rel: &str, base: &str) -> bool {
    if base == "." {
        return true;
    }
    rel == base || rel.starts_with(&format!("{base}/"))
}

fn writable_covers(base: &str, path: &str) -> bool {
    if base == "." {
        return true;
    }
    rel_under(path, base)
}

fn matches_rel_pattern(pattern: &str, rel: &str) -> bool {
    if pattern == "." {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix("/**") {
        return rel == prefix || rel.starts_with(&format!("{prefix}/"));
    }
    if let Some(prefix) = pattern.strip_suffix('/') {
        return rel_under(rel, prefix);
    }
    rel == pattern || rel.starts_with(&format!("{pattern}/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_starter_allowlist() {
        let p = Policy::default();
        assert_eq!(
            p.decide_network("registry.npmjs.org").verdict,
            Verdict::Allow
        );
        assert_eq!(p.decide_network("evil.example").verdict, Verdict::Block);
        assert_eq!(
            p.decide_network("REGISTRY.NPMJS.ORG.").verdict,
            Verdict::Allow
        );
    }

    #[test]
    fn block_wins_over_ask_and_allow() {
        let p = Policy::load(None, None).unwrap();
        let mut p2 = p.clone();
        p2.ask.push("registry.npmjs.org".into());
        assert_eq!(
            p2.decide_network("registry.npmjs.org").verdict,
            Verdict::Ask
        );
        p2.block.push("registry.npmjs.org".into());
        assert_eq!(
            p2.decide_network("registry.npmjs.org").verdict,
            Verdict::Block
        );
    }

    #[test]
    fn project_may_tighten_not_loosen() {
        let dir = tempfile::tempdir().unwrap();
        let personal = dir.path().join("personal.toml");
        let project = dir.path().join("project.toml");
        std::fs::write(&personal, "[network]\nallow = [\"api.example.com\"]\n").unwrap();
        std::fs::write(
            &project,
            "[network]\nallow = [\"api.example.com\"]\nask = [\"api.example.com\"]\n",
        )
        .unwrap();
        let p = Policy::load(Some(&personal), Some(&project)).unwrap();
        assert_eq!(p.decide_network("api.example.com").verdict, Verdict::Ask);

        std::fs::write(&project, "[network]\nallow = [\"evil.example.com\"]\n").unwrap();
        let e = Policy::load(Some(&personal), Some(&project)).unwrap_err();
        assert!(e.0.contains("cannot loosen"), "{}", e.0);

        std::fs::write(&project, "[files]\nwritable = [\"../outside\"]\n").unwrap();
        assert!(Policy::load(Some(&personal), Some(&project)).is_err());
    }

    #[test]
    fn wildcard_allow_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("personal.toml");
        std::fs::write(&f, "[network]\nallow = [\"*\"]\n").unwrap();
        assert!(Policy::load(Some(&f), None).is_err());
    }

    #[test]
    fn project_narrows_writable() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("project.toml");
        std::fs::write(&f, "[files]\nwritable = [\"src\"]\n").unwrap();
        let p = Policy::load(None, Some(&f)).unwrap();
        assert_eq!(p.decide_write("src/a.rs").verdict, Verdict::Allow);
        assert_eq!(p.decide_write("README.md").verdict, Verdict::Block);
    }

    #[test]
    fn address_cidr_rules_match_and_tighten() {
        let dir = tempfile::tempdir().unwrap();
        let personal = dir.path().join("personal.toml");
        let project = dir.path().join("project.toml");
        std::fs::write(
            &personal,
            "[network]\nallow = [\"10.0.0.0/8\", \"127.0.0.1\"]\nblock = [\"10.9.0.0/16\"]\n",
        )
        .unwrap();
        let p = Policy::load(Some(&personal), None).unwrap();
        assert_eq!(p.decide_network("10.1.2.3").verdict, Verdict::Allow);
        assert!(p.allowed_exact("10.1.2.3"));
        assert_eq!(p.decide_network("10.9.2.3").verdict, Verdict::Block);
        assert_eq!(p.decide_network("192.168.1.1").verdict, Verdict::Block);
        assert_eq!(
            p.decide_address("10.9.1.1".parse().unwrap())
                .unwrap()
                .verdict,
            Verdict::Block
        );
        assert!(p.decide_address("10.1.1.1".parse().unwrap()).is_none());

        // Project may narrow the personal range, never widen it.
        std::fs::write(&project, "[network]\nallow = [\"10.1.0.0/16\"]\n").unwrap();
        assert!(Policy::load(Some(&personal), Some(&project)).is_ok());
        std::fs::write(&project, "[network]\nallow = [\"10.0.0.0/7\"]\n").unwrap();
        assert!(Policy::load(Some(&personal), Some(&project)).is_err());
        std::fs::write(&project, "[network]\nallow = [\"11.0.0.0/8\"]\n").unwrap();
        assert!(Policy::load(Some(&personal), Some(&project)).is_err());

        std::fs::write(&personal, "[network]\nallow = [\"0.0.0.0/0\"]\n").unwrap();
        assert!(Policy::load(Some(&personal), None).is_err());
    }

    #[test]
    fn snapshot_limits_parse_and_project_only_tightens() {
        let dir = tempfile::tempdir().unwrap();
        let personal = dir.path().join("personal.toml");
        let project = dir.path().join("project.toml");
        std::fs::write(
            &personal,
            "[snapshots]\nmax_size = \"10M\"\nkeep_days = 7\n",
        )
        .unwrap();
        let p = Policy::load(Some(&personal), None).unwrap();
        assert_eq!(p.snapshot_limits().max_bytes, 10 * 1024 * 1024);
        assert_eq!(p.snapshot_limits().keep_days, 7);
        std::fs::write(&project, "[snapshots]\nmax_size = 1048576\n").unwrap();
        let p = Policy::load(Some(&personal), Some(&project)).unwrap();
        assert_eq!(p.snapshot_limits().max_bytes, 1048576);
        assert_eq!(p.snapshot_limits().keep_days, 7);
        std::fs::write(&project, "[snapshots]\nmax_size = \"20M\"\n").unwrap();
        assert!(Policy::load(Some(&personal), Some(&project)).is_err());
        std::fs::write(&project, "[snapshots]\nkeep_days = 8\n").unwrap();
        assert!(Policy::load(Some(&personal), Some(&project)).is_err());
        std::fs::write(&personal, "[snapshots]\nkeep_days = 0\n").unwrap();
        assert!(Policy::load(Some(&personal), None).is_err());
    }

    #[test]
    fn protected_write_is_ask_and_bad_hosts_block() {
        let p = Policy::default();
        assert_eq!(p.decide_write(".git/config").verdict, Verdict::Ask);
        assert_eq!(
            p.decide_write(".github/workflows/a.yml").verdict,
            Verdict::Allow
        );
        assert_eq!(
            p.decide_network("secret.attacker.com").verdict,
            Verdict::Block
        );
        assert_eq!(p.decide_network("bad host").verdict, Verdict::Block);
        assert!(
            p.decide_network("bad host")
                .rule
                .starts_with("invalid-host")
        );
    }

    #[test]
    fn secret_rules_load_and_project_only_narrows() {
        let dir = tempfile::tempdir().unwrap();
        let personal = dir.path().join("personal.toml");
        let project = dir.path().join("project.toml");
        std::fs::write(
            &personal,
            "[secrets.github]\nfor = [\"api.github.com\", \"*.github.com\"]\n",
        )
        .unwrap();
        let p = Policy::load(Some(&personal), None).unwrap();
        let rule = &p.secret_rules()["github"];
        assert_eq!(rule.for_hosts, vec!["api.github.com", "*.github.com"]);
        assert!(host_pattern_matches("*.github.com", "raw.github.com"));
        assert!(!host_pattern_matches("*.github.com", "github.com.evil"));

        // Project may narrow for-hosts but cannot add hosts or define secrets.
        std::fs::write(&project, "[secrets.github]\nfor = [\"api.github.com\"]\n").unwrap();
        let p = Policy::load(Some(&personal), Some(&project)).unwrap();
        assert_eq!(p.secret_rules()["github"].for_hosts, vec!["api.github.com"]);
        std::fs::write(&project, "[secrets.github]\nfor = [\"evil.example.com\"]\n").unwrap();
        let e = Policy::load(Some(&personal), Some(&project)).unwrap_err();
        assert!(e.0.contains("cannot loosen personal secret"), "{}", e.0);
        std::fs::write(&project, "[secrets.other]\nfor = [\"api.github.com\"]\n").unwrap();
        assert!(Policy::load(Some(&personal), Some(&project)).is_err());

        std::fs::write(&personal, "[secrets.github]\nfor = [\"*\"]\n").unwrap();
        assert!(Policy::load(Some(&personal), None).is_err());
        std::fs::write(&personal, "[secrets.github]\n").unwrap();
        assert!(Policy::load(Some(&personal), None).is_err());
        std::fs::write(&personal, "[secrets.bad-name]\nfor = [\"a.example\"]\n").unwrap();
        assert!(Policy::load(Some(&personal), None).is_err());
    }
}
