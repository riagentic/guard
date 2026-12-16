//! Where secrets live on a Linux home folder.
//!
//! The list is data: home-relative paths hidden inside the box. The agent's
//! own login files (Claude Code and OpenCode state) are intentionally not
//! here; the agent needs them to work, and guard hides every *other* secret.

use std::path::{Path, PathBuf};

/// Relative to home. Inside the box each existing path is replaced by a
/// read-only decoy holding the session canary key (a tmpfs empty mask if no
/// canary was generated). Missing paths are skipped (home is read-only, so
/// they cannot be created inside the box).
pub const SECRET_PATHS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".netrc",
    ".git-credentials",
    ".bash_history",
    ".zsh_history",
    ".python_history",
    ".psql_history",
    ".mysql_history",
    ".pki",
    ".password-store",
    ".local/share/keyrings",
    ".config/gh",
    ".config/gcloud",
    ".config/hub",
    ".config/BraveSoftware",
    ".config/chromium",
    ".config/google-chrome",
    ".config/microsoft-edge",
    ".config/Signal",
    ".config/Code/User/globalStorage",
    ".mozilla",
    ".thunderbird",
    ".local/share/1Password",
    ".local/share/keepassxc",
    ".config/guard/secrets",
];

/// The existing secret paths under `home`, in list order.
pub fn existing(home: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for rel in SECRET_PATHS {
        let p = home.join(rel);
        if std::fs::symlink_metadata(&p).is_ok() {
            out.push(p);
        }
    }
    out
}

/// All paths, whether present or not (used by tests and docs).
pub fn all(home: &Path) -> Vec<PathBuf> {
    SECRET_PATHS.iter().map(|r| home.join(r)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_skips_missing_and_includes_agent_state() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join(".ssh")).unwrap();
        std::fs::create_dir_all(d.path().join(".local/share/opencode")).unwrap();
        std::fs::create_dir_all(d.path().join(".claude")).unwrap();
        let got = existing(d.path());
        assert!(got.ends_with(&[d.path().join(".ssh")]));
        let all = all(d.path());
        assert!(
            !all.iter().any(|p| p.ends_with(".claude")),
            "Claude's own login stays visible"
        );
        assert!(
            !all.iter().any(|p| p.ends_with("opencode")),
            "OpenCode's own login stays visible"
        );
    }
}
