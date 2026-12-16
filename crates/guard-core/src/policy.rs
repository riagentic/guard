//! guard.toml -> rules. `decide` is allow | ask | block.
//!
//! Project rules may only tighten personal rules. A project file that tries to
//! loosen them is refused (fail closed), never silently ignored.

use crate::snapshot::{SnapshotLimits, parse_size};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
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

/// Cloud AI providers. Private mode blocks these even if a rule tries to allow
/// them, so a company that may not use cloud AI cannot reach them by accident.
pub const CLOUD_AI: &[&str] = &[
    "anthropic.com",
    "*.anthropic.com",
    "claude.ai",
    "openai.com",
    "*.openai.com",
    "chatgpt.com",
    "openrouter.ai",
    "deepseek.com",
    "*.deepseek.com",
    "generativelanguage.googleapis.com",
    "gemini.google.com",
    "aistudio.google.com",
    "api.mistral.ai",
    "api.groq.com",
    "api.x.ai",
    "api.together.xyz",
    "api.cohere.com",
    "api.perplexity.ai",
];

/// Local model servers reachable through the gate in private mode
/// (Ollama, llama.cpp, LM Studio, qwen-fitq): the loopback names.
pub const LOCAL_MODEL_HOSTS: &[&str] = &["localhost", "127.0.0.1", "::1"];

/// A built-in rule pack: a named, shareable set of rules selected with
/// `packs = ["name"]` in guard.toml.
#[derive(Clone, Copy, Debug)]
pub struct Pack {
    pub name: &'static str,
    pub about: &'static str,
    pub toml: &'static str,
}

pub const PACKS: &[Pack] = &[
    Pack {
        name: "web",
        about: "Web front-end work: common CDNs, fonts and package hosts",
        toml: r#"[network]
allow = ["cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "esm.sh", "fonts.googleapis.com", "fonts.gstatic.com"]
"#,
    },
    Pack {
        name: "rust",
        about: "Rust toolchain docs, releases and playground",
        toml: r#"[network]
allow = ["docs.rs", "static.rust-lang.org", "sh.rustup.rs", "play.rust-lang.org"]
"#,
    },
    Pack {
        name: "python",
        about: "Python packaging, test index and release downloads",
        toml: r#"[network]
allow = ["test.pypi.org", "bootstrap.pypa.io", "objects.githubusercontent.com"]
"#,
    },
    Pack {
        name: "data",
        about: "Data and model hubs: Hugging Face, conda and Kaggle",
        toml: r#"[network]
allow = ["huggingface.co", "*.huggingface.co", "conda.anaconda.org", "repo.anaconda.com", "kaggle.com"]
"#,
    },
    Pack {
        name: "strict",
        about: "Banks and offices: private mode (no cloud AI, local model/company servers only) and protected CI files",
        toml: r#"[private]
enabled = true

[files]
protected = [".github/**", "Dockerfile", "docker-compose.yml", ".env"]
"#,
    },
];

pub fn builtin_pack(name: &str) -> Option<&'static Pack> {
    PACKS.iter().find(|p| p.name == name)
}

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
    private_mode: bool,
    private_servers: Vec<String>,
    private_local: bool,
    phone_listen: Option<String>,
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
            private_mode: false,
            private_servers: Vec::new(),
            private_local: true,
            phone_listen: None,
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
            private_mode: false,
            private_servers: Vec::new(),
            private_local: true,
            phone_listen: None,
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

    pub fn private_mode(&self) -> bool {
        self.private_mode
    }

    pub fn private_servers(&self) -> &[String] {
        &self.private_servers
    }

    pub fn private_local(&self) -> bool {
        self.private_local
    }

    /// Personal `[approvals] phone = "IP:port"` listen address, if set.
    pub fn phone_listen(&self) -> Option<&str> {
        self.phone_listen.as_deref()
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
            // Personal packs: ~/.config/guard/packs/<name>.toml next to home/guard.toml
            let packs_dir = path
                .parent()
                .map(|d| d.join(".config/guard/packs"))
                .unwrap_or_default();
            p.apply_personal(cfg, path, &packs_dir)?;
        }
        if let Some(path) = project
            && path.exists()
        {
            let cfg = read_config(path)?;
            // Project packs: <project>/.guard/packs/<name>.toml
            let packs_dir = path
                .parent()
                .map(|d| d.join(".guard/packs"))
                .unwrap_or_default();
            p.apply_project(cfg, path, &packs_dir)?;
        }
        Ok(p)
    }

    pub fn load_standard(home: &Path, project: &Path) -> Result<Self, PolicyError> {
        let personal = home.join("guard.toml");
        let project_cfg = project.join("guard.toml");
        Self::load(Some(&personal), Some(&project_cfg))
    }

    fn apply_personal(
        &mut self,
        mut cfg: ConfigFile,
        path: &Path,
        packs_dir: &Path,
    ) -> Result<(), PolicyError> {
        let mut explicit_allows = Vec::new();
        for name in cfg.packs.take().unwrap_or_default() {
            let (pcfg, ppath) = resolve_pack(&name, packs_dir, path)?;
            self.apply_personal_doc(pcfg, &ppath, &mut explicit_allows, true)?;
        }
        self.apply_personal_doc(cfg, path, &mut explicit_allows, false)?;
        if self.private_mode {
            for p in &explicit_allows {
                if !self.private_covers(p) {
                    return Err(err(
                        path,
                        &format!(
                            "private mode allows only local model servers and private.servers; \"{p}\" is not allowed (move it to [private] servers or remove it)"
                        ),
                    ));
                }
            }
            self.filter_allow_private();
        }
        Ok(())
    }

    fn apply_personal_doc(
        &mut self,
        cfg: ConfigFile,
        path: &Path,
        explicit_allows: &mut Vec<String>,
        is_pack: bool,
    ) -> Result<(), PolicyError> {
        if is_pack && cfg.packs.is_some() {
            return Err(err(path, "a pack file cannot include packs"));
        }
        if is_pack && cfg.secrets.is_some() {
            return Err(err(
                path,
                "secret rules belong in guard.toml, not in a rule pack",
            ));
        }
        if is_pack && cfg.snapshots.is_some() {
            return Err(err(
                path,
                "snapshot limits belong in guard.toml, not in a rule pack",
            ));
        }
        if is_pack && cfg.approvals.is_some() {
            return Err(err(
                path,
                "approval settings belong in guard.toml, not in a rule pack",
            ));
        }
        if let Some(net) = cfg.network {
            for h in net.allow.unwrap_or_default() {
                let pat = normalize_pattern(&h).map_err(|e| err(path, &e))?;
                if pat == "*" {
                    return Err(err(path, "wildcard allow \"*\" is refused; list hosts"));
                }
                explicit_allows.push(pat.clone());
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
        if let Some(pr) = cfg.private {
            if let Some(en) = pr.enabled {
                if en {
                    self.private_mode = true;
                } else if self.private_mode {
                    return Err(err(path, "private mode cannot be disabled here"));
                }
            }
            if let Some(servers) = pr.servers {
                if !self.private_mode {
                    return Err(err(
                        path,
                        "private.servers requires [private] enabled = true",
                    ));
                }
                for s in servers {
                    let pat = normalize_pattern(&s).map_err(|e| err(path, &e))?;
                    if pat == "*" {
                        return Err(err(
                            path,
                            "private.servers wildcard \"*\" is refused; list servers",
                        ));
                    }
                    if let Some(ai) = private_cloud_ai_match(&pat) {
                        return Err(err(
                            path,
                            &format!(
                                "private mode blocks cloud AI host \"{ai}\"; \"{s}\" cannot be a private server"
                            ),
                        ));
                    }
                    if !self.private_servers.contains(&pat) {
                        self.private_servers.push(pat.clone());
                    }
                    if !self.allow.contains(&pat) {
                        self.allow.push(pat);
                    }
                }
            }
            if let Some(local) = pr.local {
                if !self.private_mode {
                    return Err(err(path, "private.local requires [private] enabled = true"));
                }
                self.private_local = local;
            }
        }
        if let Some(ap) = cfg.approvals
            && let Some(phone) = ap.phone
        {
            let addr: SocketAddr = phone.trim().parse().map_err(|_| {
                err(
                    path,
                    &format!("approvals.phone must be an IP:port address, got \"{phone}\""),
                )
            })?;
            self.phone_listen = Some(addr.to_string());
        }
        Ok(())
    }

    fn apply_project(
        &mut self,
        mut cfg: ConfigFile,
        path: &Path,
        packs_dir: &Path,
    ) -> Result<(), PolicyError> {
        for name in cfg.packs.take().unwrap_or_default() {
            let (pcfg, ppath) = resolve_pack(&name, packs_dir, path)?;
            self.apply_project_doc(pcfg, &ppath, true)?;
        }
        self.apply_project_doc(cfg, path, false)?;
        if self.private_mode {
            self.filter_allow_private();
        }
        Ok(())
    }

    fn apply_project_doc(
        &mut self,
        cfg: ConfigFile,
        path: &Path,
        is_pack: bool,
    ) -> Result<(), PolicyError> {
        if cfg.approvals.is_some() {
            return Err(err(
                path,
                "approvals belong in personal guard.toml; project rules cannot set them",
            ));
        }
        if is_pack && cfg.packs.is_some() {
            return Err(err(path, "a pack file cannot include packs"));
        }
        if is_pack && cfg.secrets.is_some() {
            return Err(err(
                path,
                "secret rules belong in guard.toml, not in a rule pack",
            ));
        }
        if is_pack && cfg.snapshots.is_some() {
            return Err(err(
                path,
                "snapshot limits belong in guard.toml, not in a rule pack",
            ));
        }
        if is_pack && cfg.approvals.is_some() {
            return Err(err(
                path,
                "approval settings belong in guard.toml, not in a rule pack",
            ));
        }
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
        if let Some(pr) = cfg.private {
            if let Some(en) = pr.enabled {
                if en {
                    self.private_mode = true;
                } else if self.private_mode {
                    return Err(err(path, "project cannot disable private mode"));
                }
            }
            if let Some(servers) = pr.servers
                && !servers.is_empty()
            {
                return Err(err(
                    path,
                    "project cannot add private servers; list them in personal guard.toml",
                ));
            }
            if let Some(local) = pr.local {
                if !self.private_mode {
                    return Err(err(path, "private.local requires [private] enabled = true"));
                }
                if local && !self.private_local {
                    return Err(err(
                        path,
                        "project cannot loosen private mode local model access",
                    ));
                }
                if !local {
                    self.private_local = false;
                }
            }
        }
        Ok(())
    }

    /// Is this allow pattern still reachable in private mode?
    fn private_covers(&self, pattern: &str) -> bool {
        if self.private_local && LOCAL_MODEL_HOSTS.contains(&pattern) {
            return true;
        }
        self.private_servers
            .iter()
            .any(|server| covers(server, pattern))
    }

    fn filter_allow_private(&mut self) {
        let servers = self.private_servers.clone();
        let local = self.private_local;
        self.allow.retain(|p| {
            (local && LOCAL_MODEL_HOSTS.contains(&p.as_str()))
                || servers.iter().any(|s| covers(s, p))
        });
        if local {
            for h in LOCAL_MODEL_HOSTS {
                if !self.allow.iter().any(|p| p == h) {
                    self.allow.push((*h).to_string());
                }
            }
        }
        for s in &servers {
            if !self.allow.contains(s) {
                self.allow.push(s.clone());
            }
        }
    }

    fn private_blocks_host(&self, host: &str) -> bool {
        self.private_mode && private_cloud_ai_match(host).is_some()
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
        if let Some(ai) = self
            .private_mode
            .then(|| private_cloud_ai_match(&host))
            .flatten()
        {
            return Decision {
                verdict: Verdict::Block,
                rule: format!("block:private-ai:{ai}"),
            };
        }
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
        if self.private_blocks_host(&host) {
            return false;
        }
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
        if self.private_blocks_host(&host) {
            return false;
        }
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
    packs: Option<Vec<String>>,
    #[serde(default)]
    network: Option<NetworkSection>,
    #[serde(default)]
    files: Option<FilesSection>,
    #[serde(default)]
    snapshots: Option<SnapshotsSection>,
    #[serde(default)]
    secrets: Option<BTreeMap<String, SecretSection>>,
    #[serde(default)]
    private: Option<PrivateSection>,
    #[serde(default)]
    approvals: Option<ApprovalsSection>,
}

#[derive(Debug, Default, Deserialize)]
struct ApprovalsSection {
    #[serde(default)]
    phone: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct PrivateSection {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    servers: Option<Vec<String>>,
    #[serde(default)]
    local: Option<bool>,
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

/// Resolve a pack by name: a file in the scope's packs folder overrides a
/// built-in pack of the same name.
fn resolve_pack(
    name: &str,
    packs_dir: &Path,
    cfg_path: &Path,
) -> Result<(ConfigFile, PathBuf), PolicyError> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !valid {
        return Err(err(cfg_path, &format!("invalid rule pack name \"{name}\"")));
    }
    let file = packs_dir.join(format!("{name}.toml"));
    if file.exists() {
        let cfg = read_config(&file)?;
        return Ok((cfg, file));
    }
    if let Some(p) = builtin_pack(name) {
        let cfg: ConfigFile = toml::from_str(p.toml)
            .map_err(|e| err(cfg_path, &format!("bad built-in pack \"{name}\": {e}")))?;
        return Ok((cfg, cfg_path.to_path_buf()));
    }
    let names: Vec<&str> = PACKS.iter().map(|p| p.name).collect();
    Err(err(
        cfg_path,
        &format!(
            "unknown rule pack \"{name}\" (built-in: {}; or place {name}.toml in {})",
            names.join(", "),
            packs_dir.display()
        ),
    ))
}

/// First cloud AI pattern matching this host (or, when passed a pattern,
/// covering any cloud AI host).
fn private_cloud_ai_match(host_or_pattern: &str) -> Option<&'static str> {
    CLOUD_AI.iter().copied().find(|ai| {
        // exact host match for a concrete host, or a pattern that would
        // allow a cloud AI host (e.g. "*.com" or "*.openai.com")
        matches_pattern(ai, host_or_pattern)
            || (host_or_pattern.contains('*') && matches_pattern(host_or_pattern, ai))
    })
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

    #[test]
    fn builtin_packs_add_rules_and_unknown_pack_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("guard.toml");
        std::fs::write(&f, "packs = [\"rust\", \"web\", \"python\", \"data\"]\n").unwrap();
        let p = Policy::load(Some(&f), None).unwrap();
        for host in [
            "docs.rs",
            "cdn.jsdelivr.net",
            "test.pypi.org",
            "huggingface.co",
            "cdn-lfs.huggingface.co",
        ] {
            assert_eq!(p.decide_network(host).verdict, Verdict::Allow, "{host}");
        }
        assert_eq!(p.decide_network("evil.example").verdict, Verdict::Block);

        std::fs::write(&f, "packs = [\"nope\"]\n").unwrap();
        let e = Policy::load(Some(&f), None).unwrap_err();
        assert!(e.0.contains("unknown rule pack"), "{}", e.0);
        std::fs::write(&f, "packs = [\"../escape\"]\n").unwrap();
        let e = Policy::load(Some(&f), None).unwrap_err();
        assert!(e.0.contains("invalid rule pack name"), "{}", e.0);
        // A pack file may not carry snapshot limits or secrets.
        let packs = dir.path().join(".config/guard/packs");
        std::fs::create_dir_all(&packs).unwrap();
        std::fs::write(packs.join("bad.toml"), "[snapshots]\nkeep_days = 2\n").unwrap();
        std::fs::write(&f, "packs = [\"bad\"]\n").unwrap();
        assert!(Policy::load(Some(&f), None).is_err());
    }

    #[test]
    fn personal_pack_file_overrides_builtin_and_rejects_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("guard.toml");
        let packs = dir.path().join(".config/guard/packs");
        std::fs::create_dir_all(&packs).unwrap();
        std::fs::write(
            packs.join("web.toml"),
            "[network]\nallow = [\"only.example\"]\n",
        )
        .unwrap();
        std::fs::write(&f, "packs = [\"web\"]\n").unwrap();
        let p = Policy::load(Some(&f), None).unwrap();
        assert_eq!(p.decide_network("only.example").verdict, Verdict::Allow);
        assert_eq!(p.decide_network("cdn.jsdelivr.net").verdict, Verdict::Block);

        std::fs::write(
            packs.join("web.toml"),
            "[secrets.github]\nfor = [\"api.github.com\"]\n",
        )
        .unwrap();
        let e = Policy::load(Some(&f), None).unwrap_err();
        assert!(e.0.contains("not in a rule pack"), "{}", e.0);
    }

    #[test]
    fn private_mode_allows_only_local_models_and_named_servers() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("guard.toml");
        std::fs::write(
            &f,
            "[private]\nenabled = true\nservers = [\"llm.company.example\"]\n",
        )
        .unwrap();
        let p = Policy::load(Some(&f), None).unwrap();
        assert!(p.private_mode());
        assert!(p.private_local());
        assert_eq!(p.private_servers(), ["llm.company.example"]);
        for host in ["llm.company.example", "localhost", "127.0.0.1", "::1"] {
            assert_eq!(p.decide_network(host).verdict, Verdict::Allow, "{host}");
            assert!(p.explicitly_allowed(host), "{host}");
        }
        assert!(p.explicitly_allowed("localhost"));
        // Default package and AI hosts are no longer allowed.
        assert_eq!(
            p.decide_network("registry.npmjs.org").verdict,
            Verdict::Block
        );
        for host in [
            "api.anthropic.com",
            "claude.ai",
            "api.openai.com",
            "chatgpt.com",
            "openrouter.ai",
            "api.deepseek.com",
            "generativelanguage.googleapis.com",
        ] {
            let d = p.decide_network(host);
            assert_eq!(d.verdict, Verdict::Block, "{host}");
            assert!(d.rule.starts_with("block:private-ai:"), "{}", d.rule);
            assert!(!p.explicitly_allowed(host), "{host}");
        }

        // Company-only: local loopback off.
        std::fs::write(
            &f,
            "[private]\nenabled = true\nlocal = false\nservers = [\"llm.company.example\"]\n",
        )
        .unwrap();
        let p = Policy::load(Some(&f), None).unwrap();
        assert_eq!(
            p.decide_network("llm.company.example").verdict,
            Verdict::Allow
        );
        assert_eq!(p.decide_network("localhost").verdict, Verdict::Block);
        assert_eq!(p.decide_network("127.0.0.1").verdict, Verdict::Block);

        // Cloud AI cannot be named as a private server; wildcard servers refused.
        for bad in [
            "api.openai.com",
            "*.openai.com",
            "*.com",
            "*",
            "api.anthropic.com",
        ] {
            std::fs::write(
                &f,
                format!("[private]\nenabled = true\nservers = [\"{bad}\"]\n"),
            )
            .unwrap();
            assert!(Policy::load(Some(&f), None).is_err(), "{bad}");
        }
        // Private mode and an explicit non-private allow conflict (fail closed).
        std::fs::write(
            &f,
            "[network]\nallow = [\"example.org\"]\n[private]\nenabled = true\n",
        )
        .unwrap();
        let e = Policy::load(Some(&f), None).unwrap_err();
        assert!(e.0.contains("private mode allows only"), "{}", e.0);
        // servers requires enabled; local requires enabled.
        std::fs::write(&f, "[private]\nservers = [\"llm.company.example\"]\n").unwrap();
        assert!(Policy::load(Some(&f), None).is_err());
        std::fs::write(&f, "[private]\nlocal = false\n").unwrap();
        assert!(Policy::load(Some(&f), None).is_err());
    }

    #[test]
    fn strict_pack_private_mode_and_project_only_tightens() {
        let dir = tempfile::tempdir().unwrap();
        let personal = dir.path().join("home/guard.toml");
        let project = dir.path().join("proj/guard.toml");
        std::fs::create_dir_all(personal.parent().unwrap()).unwrap();
        std::fs::create_dir_all(project.parent().unwrap()).unwrap();
        std::fs::write(&personal, "packs = [\"strict\"]\n").unwrap();
        let p = Policy::load(Some(&personal), None).unwrap();
        assert!(p.private_mode());
        assert_eq!(p.decide_network("api.openai.com").verdict, Verdict::Block);
        assert_eq!(
            p.decide_network("registry.npmjs.org").verdict,
            Verdict::Block
        );
        assert_eq!(p.decide_network("localhost").verdict, Verdict::Allow);
        assert_eq!(
            p.decide_write(".github/workflows/ci.yml").verdict,
            Verdict::Ask
        );
        assert_eq!(p.decide_write("Dockerfile").verdict, Verdict::Ask);
        // Project cannot disable private mode or add servers or re-open local.
        std::fs::write(&project, "[private]\nenabled = false\n").unwrap();
        assert!(Policy::load(Some(&personal), Some(&project)).is_err());
        std::fs::write(&project, "[private]\nservers = [\"llm.company.example\"]\n").unwrap();
        assert!(Policy::load(Some(&personal), Some(&project)).is_err());
        // Project can tighten local off.
        std::fs::write(&project, "[private]\nenabled = true\nlocal = false\n").unwrap();
        let p = Policy::load(Some(&personal), Some(&project)).unwrap();
        assert_eq!(p.decide_network("localhost").verdict, Verdict::Block);
        // Project cannot turn local back on after personal set local = false.
        std::fs::write(
            &personal,
            "[private]\nenabled = true\nlocal = false\nservers = [\"llm.company.example\"]\n",
        )
        .unwrap();
        std::fs::write(&project, "[private]\nlocal = true\n").unwrap();
        assert!(Policy::load(Some(&personal), Some(&project)).is_err());

        // Project can enable private mode (tightening) even without personal private.
        std::fs::write(&personal, "").unwrap();
        std::fs::write(&project, "packs = [\"strict\"]\n").unwrap();
        let p = Policy::load(Some(&personal), Some(&project)).unwrap();
        assert!(p.private_mode());
        assert_eq!(
            p.decide_network("registry.npmjs.org").verdict,
            Verdict::Block
        );
        assert_eq!(
            p.decide_network("api.anthropic.com").verdict,
            Verdict::Block
        );
        assert_eq!(p.decide_network("localhost").verdict, Verdict::Allow);
    }

    #[test]
    fn project_pack_cannot_add_allows_it_does_not_already_have() {
        let dir = tempfile::tempdir().unwrap();
        let personal = dir.path().join("home/guard.toml");
        let project = dir.path().join("proj/guard.toml");
        std::fs::create_dir_all(personal.parent().unwrap()).unwrap();
        std::fs::create_dir_all(project.parent().unwrap()).unwrap();
        std::fs::write(&personal, "").unwrap();
        std::fs::write(&project, "packs = [\"rust\"]\n").unwrap();
        let e = Policy::load(Some(&personal), Some(&project)).unwrap_err();
        assert!(e.0.contains("cannot loosen"), "{}", e.0);
        // Once personally allowed (via the pack), the project pack is a no-op.
        std::fs::write(&personal, "packs = [\"rust\"]\n").unwrap();
        let p = Policy::load(Some(&personal), Some(&project)).unwrap();
        assert_eq!(p.decide_network("docs.rs").verdict, Verdict::Allow);
    }

    #[test]
    fn phone_approvals_are_personal_only_and_validated() {
        let dir = tempfile::tempdir().unwrap();
        let personal = dir.path().join("home/guard.toml");
        let project = dir.path().join("proj/guard.toml");
        std::fs::create_dir_all(personal.parent().unwrap()).unwrap();
        std::fs::create_dir_all(project.parent().unwrap()).unwrap();
        std::fs::write(&personal, "[approvals]\nphone = \"0.0.0.0:8787\"\n").unwrap();
        let p = Policy::load(Some(&personal), None).unwrap();
        assert_eq!(p.phone_listen(), Some("0.0.0.0:8787"));

        // Invalid listen address fails closed.
        std::fs::write(&personal, "[approvals]\nphone = \"example.org:8787\"\n").unwrap();
        assert!(Policy::load(Some(&personal), None).is_err());
        std::fs::write(&personal, "[approvals]\nphone = \"nope\"\n").unwrap();
        assert!(Policy::load(Some(&personal), None).is_err());

        // Project rules cannot route approvals; packs cannot either.
        std::fs::write(&personal, "").unwrap();
        std::fs::write(&project, "[approvals]\nphone = \"0.0.0.0:8787\"\n").unwrap();
        let e = Policy::load(Some(&personal), Some(&project)).unwrap_err();
        assert!(e.0.contains("approvals belong in personal"), "{}", e.0);

        let packs = dir.path().join("home/.config/guard/packs");
        std::fs::create_dir_all(&packs).unwrap();
        std::fs::write(
            packs.join("bad.toml"),
            "[approvals]\nphone = \"127.0.0.1:8787\"\n",
        )
        .unwrap();
        std::fs::write(&personal, "packs = [\"bad\"]\n").unwrap();
        let e = Policy::load(Some(&personal), None).unwrap_err();
        assert!(e.0.contains("not in a rule pack"), "{}", e.0);
    }
}
