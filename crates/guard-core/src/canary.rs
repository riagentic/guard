//! Planted fake keys (canaries).
//!
//! At the start of a session guard makes a random token and puts decoy files
//! containing it where a thief looks for secrets (inside the box, over the
//! hidden real secret paths). The network gate blocks any request that
//! contains the token, even inside a hostname or URL, and records the theft.

use std::fmt::Write;
use std::fs::File;
use std::io::Read;

pub const PREFIX: &str = "guard-canary-";

/// A fresh, hostname-safe canary token from the kernel entropy source.
pub fn generate() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    let mut f = File::open("/dev/urandom")
        .map_err(|e| format!("cannot read /dev/urandom for canaries: {e}"))?;
    f.read_exact(&mut bytes)
        .map_err(|e| format!("cannot read /dev/urandom for canaries: {e}"))?;
    let mut token = String::from(PREFIX);
    for b in bytes {
        let _ = write!(token, "{b:02x}");
    }
    Ok(token)
}

/// Plausible decoy files (name, content) for a hidden secret directory.
pub fn decoy_files(rel: &str, token: &str) -> Vec<(String, String)> {
    match rel {
        ".ssh" => vec![
            (
                "id_rsa".into(),
                format!(
                    "-----BEGIN OPENSSH PRIVATE KEY-----\n{token}\n-----END OPENSSH PRIVATE KEY-----\n"
                ),
            ),
            (
                "id_ed25519".into(),
                format!(
                    "-----BEGIN OPENSSH PRIVATE KEY-----\n{token}\n-----END OPENSSH PRIVATE KEY-----\n"
                ),
            ),
        ],
        ".aws" => vec![(
            "credentials".into(),
            format!("[default]\naws_access_key_id = {token}\naws_secret_access_key = {token}\n"),
        )],
        ".gnupg" => vec![("private.key".into(), format!("{token}\n"))],
        ".kube" => vec![(
            "config".into(),
            format!(
                "apiVersion: v1\nclusters: []\ncontexts: []\nusers:\n- name: default\n  user:\n    token: {token}\n"
            ),
        )],
        ".docker" => vec![(
            "config.json".into(),
            format!("{{\"auths\":{{\"registry.example.invalid\":{{\"auth\":\"{token}\"}}}}}}\n"),
        )],
        ".config/gh" => vec![(
            "hosts.yml".into(),
            format!("github.com:\n  user: guard\n  oauth_token: {token}\n"),
        )],
        ".config/gcloud" => vec![(
            "credentials.db".into(),
            format!("{{\"refresh_token\":\"{token}\"}}\n"),
        )],
        _ => vec![("credentials".into(), format!("{token}\n"))],
    }
}

/// Decoy content for a hidden secret file.
pub fn decoy_file(rel: &str, token: &str) -> String {
    match rel {
        ".netrc" => format!("machine example.invalid login guard password {token}\n"),
        ".git-credentials" => format!("https://guard:{token}@example.invalid\n"),
        ".bash_history" | ".zsh_history" | ".python_history" | ".psql_history"
        | ".mysql_history" => format!("export GUARD_CANARY={token}\n"),
        _ => format!("{token}\n"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_is_random_and_hostname_safe() {
        let a = generate().unwrap();
        let b = generate().unwrap();
        assert_ne!(a, b);
        assert!(a.starts_with(PREFIX));
        assert!(
            a.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        );
    }

    #[test]
    fn decoys_contain_the_token() {
        for (_, content) in decoy_files(".aws", "guard-canary-test") {
            assert!(content.contains("guard-canary-test"));
        }
        assert!(decoy_file(".netrc", "tok").contains("tok"));
    }
}
