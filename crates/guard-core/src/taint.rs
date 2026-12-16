//! Session taint: after the agent reads external content (a web page, an
//! issue, a downloaded file or a tool answer) through the gate, anything that
//! sends data out needs a person.
//!
//! The agent's own AI endpoints and package registries are trusted plumbing,
//! not untrusted external content; every other response marks the session.

use crate::policy::normalize_host;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Hosts whose responses do not taint the session: the agent's own AI
/// conversation servers and the package registries used by normal builds.
pub const TRUSTED_SOURCES: &[&str] = &[
    "api.anthropic.com",
    "claude.ai",
    "console.anthropic.com",
    "api.openai.com",
    "openrouter.ai",
    "api.deepseek.com",
    "generativelanguage.googleapis.com",
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
    "pypi.org",
    "files.pythonhosted.org",
];

pub fn trusted_source(host: &str) -> bool {
    let Ok(h) = normalize_host(host) else {
        return false;
    };
    TRUSTED_SOURCES.iter().any(|t| *t == h)
}

#[derive(Clone, Default)]
pub struct TaintState {
    tainted: Arc<AtomicBool>,
    /// Extra hosts trusted for this session (for example the configured
    /// server of guard's built-in local-model agent).
    trusted: Arc<Vec<String>>,
}

impl TaintState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_trusted(hosts: Vec<String>) -> Self {
        let trusted = hosts
            .into_iter()
            .filter_map(|h| normalize_host(&h).ok())
            .collect();
        Self {
            tainted: Arc::new(AtomicBool::new(false)),
            trusted: Arc::new(trusted),
        }
    }

    pub fn is_trusted(&self, host: &str) -> bool {
        if trusted_source(host) {
            return true;
        }
        match normalize_host(host) {
            Ok(h) => self.trusted.contains(&h),
            Err(_) => false,
        }
    }

    pub fn is_tainted(&self) -> bool {
        self.tainted.load(Ordering::SeqCst)
    }

    /// Mark tainted. Returns true only for the transition from clean to
    /// tainted (so the caller records the event once).
    pub fn set(&self) -> bool {
        !self.tainted.swap(true, Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_sources_are_exact_and_everything_else_taints() {
        assert!(trusted_source("api.anthropic.com"));
        assert!(trusted_source("REGISTRY.NPMJS.ORG."));
        assert!(!trusted_source("github.com"));
        assert!(!trusted_source("api.anthropic.com.evil"));
        let t = TaintState::new();
        assert!(!t.is_tainted());
        assert!(t.set());
        assert!(!t.set());
        assert!(t.is_tainted());
        assert!(t.clone().is_tainted());
        let local = TaintState::with_trusted(vec!["127.0.0.1".into(), "LocalHost.".into()]);
        assert!(local.is_trusted("127.0.0.1"));
        assert!(local.is_trusted("localhost"));
        assert!(!local.is_trusted("127.0.0.2"));
        assert!(!local.is_tainted());
    }
}
