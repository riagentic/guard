//! Real secrets at rest (encrypted file) and their in-box stand-ins.
//!
//! Real values are encrypted with AES-256-GCM under a random per-user key in
//! `~/.config/guard/` (0700/0600). Inside the box that whole folder is hidden,
//! and the agent only receives stand-ins such as `GUARD_SECRET_github`. The
//! proxy swaps an allowed stand-in for the real value only for the hosts named
//! in `[secrets.<name>] for = [...]`.

use crate::policy::{SecretRule, host_pattern_matches, normalize_host};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const AAD_BYTES: &[u8] = b"guard-secrets-v1";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

/// The literal token an agent sees inside the box for `name`.
pub fn standin(name: &str) -> String {
    format!("GUARD_SECRET_{name}")
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedFile {
    v: u32,
    nonce: String,
    ciphertext: String,
}

pub struct SecretStore {
    dir: PathBuf,
    path: PathBuf,
    key_path: PathBuf,
}

impl SecretStore {
    pub fn new(home: &Path) -> Self {
        let dir = home.join(".config/guard");
        Self {
            path: dir.join("secrets"),
            key_path: dir.join("secrets.key"),
            dir,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn ensure_dir(&self) -> Result<(), String> {
        fs::create_dir_all(&self.dir)
            .map_err(|e| format!("cannot create {}: {e}", self.dir.display()))?;
        let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700));
        Ok(())
    }

    fn load_key(&self, create: bool) -> Result<Option<[u8; KEY_LEN]>, String> {
        match fs::read(&self.key_path) {
            Ok(bytes) => {
                if bytes.len() != KEY_LEN {
                    return Err("guard secret store key is damaged (fail closed)".into());
                }
                let mut key = [0u8; KEY_LEN];
                key.copy_from_slice(&bytes);
                Ok(Some(key))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !create {
                    return Ok(None);
                }
                self.ensure_dir()?;
                let mut key = [0u8; KEY_LEN];
                SystemRandom::new()
                    .fill(&mut key)
                    .map_err(|_| "cannot generate secret store key".to_string())?;
                write_private(&self.key_path, &key)?;
                Ok(Some(key))
            }
            Err(e) => Err(format!("cannot read secret store key: {e}")),
        }
    }

    fn load_map(&self) -> Result<BTreeMap<String, String>, String> {
        let raw = match fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => return Err(format!("cannot read secret store: {e}")),
        };
        let Some(key) = self.load_key(false)? else {
            return Err("guard secret store key is missing (fail closed)".into());
        };
        let file: EncryptedFile = serde_json::from_slice(&raw)
            .map_err(|_| "guard secret store is damaged (fail closed)".to_string())?;
        if file.v != 1 {
            return Err("guard secret store has an unsupported version".into());
        }
        let nonce = hex_decode(&file.nonce)
            .ok()
            .filter(|n| n.len() == NONCE_LEN)
            .ok_or_else(|| "guard secret store nonce is damaged".to_string())?;
        let mut ct = hex_decode(&file.ciphertext)
            .map_err(|_| "guard secret store ciphertext is damaged".to_string())?;
        let nonce_bytes: [u8; NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| "guard secret store nonce is damaged".to_string())?;
        let unbound = UnboundKey::new(&AES_256_GCM, &key)
            .map_err(|_| "guard secret store key is invalid".to_string())?;
        let key = LessSafeKey::new(unbound);
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(AAD_BYTES),
                &mut ct,
            )
            .map_err(|_| "guard secret store cannot be decrypted (fail closed)".to_string())?;
        let map: BTreeMap<String, String> = serde_json::from_slice(plain)
            .map_err(|_| "guard secret store contents are damaged".to_string())?;
        for name in map.keys() {
            if !valid_name(name) {
                return Err("guard secret store has an invalid secret name".into());
            }
        }
        Ok(map)
    }

    fn save_map(&self, map: &BTreeMap<String, String>) -> Result<(), String> {
        self.ensure_dir()?;
        let key = self
            .load_key(true)?
            .ok_or_else(|| "cannot create secret store key".to_string())?;
        let plain = serde_json::to_vec(map).map_err(|e| format!("secret store: {e}"))?;
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| "cannot generate nonce".to_string())?;
        let unbound = UnboundKey::new(&AES_256_GCM, &key)
            .map_err(|_| "secret store key is invalid".to_string())?;
        let sealing = LessSafeKey::new(unbound);
        let mut ct = plain;
        sealing
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(AAD_BYTES),
                &mut ct,
            )
            .map_err(|_| "cannot encrypt secret store".to_string())?;
        let file = EncryptedFile {
            v: 1,
            nonce: hex_encode(&nonce_bytes),
            ciphertext: hex_encode(&ct),
        };
        let bytes = serde_json::to_vec(&file).map_err(|e| format!("secret store: {e}"))?;
        write_private(&self.path, &bytes)
    }

    pub fn add(&self, name: &str, value: &str) -> Result<(), String> {
        if !valid_name(name) {
            return Err(
                "secret name must be 1-64 letters, digits or underscores (e.g. github)".into(),
            );
        }
        if value.is_empty() {
            return Err("secret value is empty".into());
        }
        if value.len() > 64 * 1024 {
            return Err("secret value is too large (max 64 KiB)".into());
        }
        let mut map = self.load_map()?;
        map.insert(name.to_string(), value.to_string());
        self.save_map(&map)
    }

    pub fn remove(&self, name: &str) -> Result<bool, String> {
        if !valid_name(name) {
            return Err("invalid secret name".into());
        }
        let mut map = self.load_map()?;
        let existed = map.remove(name).is_some();
        if existed {
            if map.is_empty() {
                match fs::remove_file(&self.path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(format!("cannot update secret store: {e}")),
                }
            } else {
                self.save_map(&map)?;
            }
        }
        Ok(existed)
    }

    pub fn names(&self) -> Result<Vec<String>, String> {
        Ok(self.load_map()?.into_keys().collect())
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "secret store path has no folder".to_string())?;
    let tmp = parent.join(format!(".tmp-{}", random_hex(6)));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot write secret store: {e}"));
    }
    drop(f);
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("cannot replace {}: {e}", path.display())
    })
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    let _ = SystemRandom::new().fill(&mut b);
    hex_encode(&b)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 15) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>, ()> {
    if !s.len().is_multiple_of(2) {
        return Err(());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for pair in b.chunks(2) {
        let hi = hex_val(pair[0]).ok_or(())?;
        let lo = hex_val(pair[1]).ok_or(())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[derive(Clone)]
struct SecretEntry {
    name: String,
    value: Vec<u8>,
    standin: Vec<u8>,
    hosts: Vec<String>,
}

/// Runtime secrets + their stand-ins. Does not implement Debug so values
/// cannot be printed by accident.
#[derive(Clone, Default)]
pub struct SecretSet {
    entries: BTreeMap<String, SecretEntry>,
}

pub struct Rewrite {
    pub data: Vec<u8>,
    pub used: Vec<String>,
}

impl std::fmt::Debug for Rewrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rewrite")
            .field("bytes", &self.data.len())
            .field("used", &self.used)
            .finish()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct StandinBlock {
    pub name: String,
    pub host: String,
}

impl SecretSet {
    /// Load only the secrets named in rules. If no secret is configured the
    /// store is not touched (so unrelated or legacy local files are ignored).
    pub fn load(home: &Path, rules: &BTreeMap<String, SecretRule>) -> Result<Self, String> {
        if rules.is_empty() {
            return Ok(Self::default());
        }
        let store = SecretStore::new(home);
        let stored = store.load_map()?;
        let mut entries = BTreeMap::new();
        for (name, rule) in rules {
            let Some(value) = stored.get(name) else {
                return Err(format!(
                    "secret \"{name}\" is configured in guard.toml but not stored; run: guard secret add {name}"
                ));
            };
            entries.insert(
                name.clone(),
                SecretEntry {
                    name: name.clone(),
                    value: value.as_bytes().to_vec(),
                    standin: standin(name).into_bytes(),
                    hosts: rule.for_hosts.clone(),
                },
            );
        }
        Ok(Self { entries })
    }

    pub fn from_parts(parts: Vec<(String, String, Vec<String>)>) -> Result<Self, String> {
        let mut entries = BTreeMap::new();
        for (name, value, hosts) in parts {
            if !valid_name(&name) {
                return Err("invalid secret name".into());
            }
            if hosts.is_empty() {
                return Err(format!("secret \"{name}\" has no allowed hosts"));
            }
            entries.insert(
                name.clone(),
                SecretEntry {
                    name: name.clone(),
                    value: value.into_bytes(),
                    standin: standin(&name).into_bytes(),
                    hosts,
                },
            );
        }
        Ok(Self { entries })
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Environment variables for the box: only names and stand-ins, never real values.
    pub fn env_pairs(&self) -> Vec<(String, String)> {
        self.entries
            .keys()
            .map(|name| {
                let k = standin(name);
                (k.clone(), k)
            })
            .collect()
    }

    pub fn covers_host(&self, host: &str) -> bool {
        let Ok(host) = normalize_host(host) else {
            return false;
        };
        self.entries
            .values()
            .any(|e| e.hosts.iter().any(|p| host_pattern_matches(p, &host)))
    }

    fn entry_allows(entry: &SecretEntry, host: &str) -> bool {
        entry.hosts.iter().any(|p| host_pattern_matches(p, host))
    }

    /// Remove real secret values from text before it is written to a record
    /// or snapshot metadata (for example an agent command line that mentions
    /// a stored key by accident). Replaced by `[redacted:<name>]`.
    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_string();
        let mut entries: Vec<&SecretEntry> = self.entries.values().collect();
        entries.sort_by_key(|e| std::cmp::Reverse(e.value.len()));
        for entry in entries {
            if entry.value.is_empty() {
                continue;
            }
            let value = String::from_utf8_lossy(&entry.value);
            if out.contains(value.as_ref()) {
                out = out.replace(value.as_ref(), &format!("[redacted:{}]", entry.name));
            }
        }
        out
    }

    /// Find the first known stand-in in `data` (used to refuse stand-ins over
    /// plain HTTP). Returns only the secret name.
    pub fn find_standin(&self, data: &[u8]) -> Option<String> {
        let mut candidates: Vec<&SecretEntry> = self.entries.values().collect();
        candidates.sort_by_key(|e| std::cmp::Reverse(e.standin.len()));
        for i in 0..data.len() {
            for entry in &candidates {
                let s = &entry.standin;
                if data[i..].starts_with(s) {
                    let end = i + s.len();
                    let boundary = end == data.len()
                        || !(data[end].is_ascii_alphanumeric() || data[end] == b'_');
                    if boundary {
                        return Some(entry.name.clone());
                    }
                }
            }
        }
        None
    }

    /// Replace allowed stand-ins with real values in one byte chunk. A stand-in
    /// present for a host not listed for that secret is refused; the error
    /// carries only the secret name and host, never a value.
    pub fn rewrite(&self, host: &str, data: &[u8]) -> Result<Rewrite, StandinBlock> {
        let mut out = Vec::with_capacity(data.len());
        let mut used: Vec<String> = Vec::new();
        let mut i = 0;
        while i < data.len() {
            let mut matched: Option<&SecretEntry> = None;
            // Longest stand-in first so a shorter name does not shadow a longer one.
            let mut candidates: Vec<&SecretEntry> = self.entries.values().collect();
            candidates.sort_by_key(|e| std::cmp::Reverse(e.standin.len()));
            for entry in candidates {
                let s = &entry.standin;
                if data[i..].starts_with(s) {
                    let end = i + s.len();
                    let boundary = end == data.len()
                        || !(data[end].is_ascii_alphanumeric() || data[end] == b'_');
                    if boundary {
                        matched = Some(entry);
                        break;
                    }
                }
            }
            if let Some(entry) = matched {
                if !Self::entry_allows(entry, host) {
                    return Err(StandinBlock {
                        name: entry.name.clone(),
                        host: host.to_string(),
                    });
                }
                out.extend_from_slice(&entry.value);
                if !used.contains(&entry.name) {
                    used.push(entry.name.clone());
                }
                i += entry.standin.len();
            } else {
                out.push(data[i]);
                i += 1;
            }
        }
        Ok(Rewrite { data: out, used })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(items: &[(&str, &[&str])]) -> BTreeMap<String, SecretRule> {
        items
            .iter()
            .map(|(n, hosts)| {
                (
                    (*n).to_string(),
                    SecretRule {
                        for_hosts: hosts.iter().map(|h| (*h).to_string()).collect(),
                    },
                )
            })
            .collect()
    }

    fn private_mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn store_encrypts_values_with_private_permissions_and_round_trips() {
        let d = tempfile::tempdir().unwrap();
        let store = SecretStore::new(d.path());
        store.add("github", "ghp_REAL_SECRET_0123456789").unwrap();
        let raw = fs::read_to_string(store.path()).unwrap();
        assert!(!raw.contains("REAL_SECRET"), "store must be encrypted");
        assert_eq!(store.names().unwrap(), vec!["github"]);
        assert_eq!(private_mode(&store.dir), 0o700);
        assert_eq!(private_mode(store.path()), 0o600);
        assert_eq!(private_mode(&store.key_path), 0o600);
        let map = store.load_map().unwrap();
        assert_eq!(map["github"], "ghp_REAL_SECRET_0123456789");

        // Wrong key / tampered ciphertext fails closed.
        let mut f: EncryptedFile = serde_json::from_str(&raw).unwrap();
        let mut b = hex_decode(&f.ciphertext).unwrap();
        b[0] ^= 1;
        f.ciphertext = hex_encode(&b);
        fs::write(store.path(), serde_json::to_vec(&f).unwrap()).unwrap();
        assert!(store.load_map().is_err());
        fs::write(store.path(), &raw).unwrap();

        store.add("github", "new-value").unwrap();
        assert!(store.remove("github").unwrap());
        assert!(!store.remove("github").unwrap());
        assert!(store.names().unwrap().is_empty());
    }

    #[test]
    fn load_fails_closed_for_configured_missing_or_corrupt_store() {
        let d = tempfile::tempdir().unwrap();
        let r = rules(&[("github", &["api.github.com"])]);
        let e = SecretSet::load(d.path(), &r).err().unwrap();
        assert!(e.contains("guard secret add github"), "{e}");
        // No configured secrets -> store is not read at all.
        assert!(SecretSet::load(d.path(), &rules(&[])).unwrap().is_empty());
        fs::create_dir_all(d.path().join(".config/guard")).unwrap();
        fs::write(d.path().join(".config/guard/secrets"), "not encrypted").unwrap();
        assert!(SecretSet::load(d.path(), &r).is_err());
    }

    #[test]
    fn rewrite_swaps_only_for_listed_hosts_and_reports_blocks() {
        let set = SecretSet::from_parts(vec![
            ("git".into(), "REAL-GIT".into(), vec!["git.example".into()]),
            (
                "github".into(),
                "REAL-GITHUB".into(),
                vec!["api.github.com".into(), "*.github.com".into()],
            ),
        ])
        .unwrap();
        let env = set.env_pairs();
        assert_eq!(
            env,
            vec![
                ("GUARD_SECRET_git".into(), "GUARD_SECRET_git".into()),
                ("GUARD_SECRET_github".into(), "GUARD_SECRET_github".into())
            ]
        );
        assert!(set.covers_host("api.github.com"));
        assert!(set.covers_host("raw.github.com"));
        assert!(!set.covers_host("evil.example"));

        let r = set
            .rewrite("api.github.com", b"Bearer GUARD_SECRET_github")
            .unwrap();
        assert_eq!(r.data, b"Bearer REAL-GITHUB");
        assert_eq!(r.used, vec!["github"]);

        // `git` must not shadow `github` when only git is configured for host.
        let r = set
            .rewrite("git.example", b"GUARD_SECRET_git GUARD_SECRET_github")
            .unwrap_err();
        assert_eq!(r.name, "github");
        let r = set.rewrite("git.example", b"GUARD_SECRET_git").unwrap();
        assert_eq!(r.data, b"REAL-GIT");

        // Stand-in for wrong host is blocked and nothing leaks in the error.
        let blocked = set
            .rewrite("evil.example", b"x GUARD_SECRET_github y")
            .unwrap_err();
        assert_eq!(blocked.name, "github");
        assert!(!format!("{blocked:?}").contains("REAL-GITHUB"));

        // Real values are never returned as a stand-in match recursively.
        let r = set
            .rewrite("api.github.com", b"GUARD_SECRET_github")
            .unwrap();
        assert_eq!(r.data, b"REAL-GITHUB");

        // Records/snapshot labels redact real values, not stand-ins.
        let red = set.redact("agent --key REAL-GITHUB GUARD_SECRET_github");
        assert_eq!(red, "agent --key [redacted:github] GUARD_SECRET_github");
    }
}
