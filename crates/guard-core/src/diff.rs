//! Project before and after: what changed. Pure over two snapshots.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileKind {
    File,
    Dir,
    Symlink(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    pub kind: FileKind,
    pub hash: String,
}

pub type Snapshot = BTreeMap<String, FileEntry>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Diff {
    pub added: Vec<String>,
    pub changed: Vec<String>,
    pub deleted: Vec<String>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.changed.is_empty() && self.deleted.is_empty()
    }

    /// Compact lines for the record: `A path`, `M path`, `D path`.
    pub fn lines(&self) -> Vec<String> {
        let mut v = Vec::new();
        for p in &self.added {
            v.push(format!("A {p}"));
        }
        for p in &self.changed {
            v.push(format!("M {p}"));
        }
        for p in &self.deleted {
            v.push(format!("D {p}"));
        }
        v
    }
}

pub fn snapshot(root: &Path) -> std::io::Result<Snapshot> {
    let mut map = BTreeMap::new();
    walk(root, Path::new(""), &mut map)?;
    Ok(map)
}

fn walk(root: &Path, rel: &Path, map: &mut Snapshot) -> std::io::Result<()> {
    let dir = root.join(rel);
    let mut entries: Vec<_> = fs::read_dir(&dir)?.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = e.file_name().to_string_lossy().into_owned();
        if SKIP_DIRS.contains(&name.as_str()) && e.file_type().map(|t| t.is_dir()).unwrap_or(false)
        {
            continue;
        }
        let child_rel: PathBuf = rel.join(&name);
        let rel_str = child_rel.to_string_lossy().replace('\\', "/");
        let meta = fs::symlink_metadata(e.path())?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = fs::read_link(e.path())?.to_string_lossy().into_owned();
            let hash = hex(&Sha256::digest(target.as_bytes()));
            map.insert(
                rel_str,
                FileEntry {
                    kind: FileKind::Symlink(target),
                    hash,
                },
            );
        } else if ft.is_dir() {
            map.insert(
                rel_str,
                FileEntry {
                    kind: FileKind::Dir,
                    hash: String::new(),
                },
            );
            walk(root, &child_rel, map)?;
        } else if ft.is_file() {
            let bytes = fs::read(e.path())?;
            let hash = hex(&Sha256::digest(&bytes));
            map.insert(
                rel_str,
                FileEntry {
                    kind: FileKind::File,
                    hash,
                },
            );
        }
    }
    Ok(())
}

pub fn diff(before: &Snapshot, after: &Snapshot) -> Diff {
    let mut d = Diff::default();
    for (p, a) in after {
        match before.get(p) {
            None => d.added.push(p.clone()),
            Some(b) if b != a => d.changed.push(p.clone()),
            Some(_) => {}
        }
    }
    for p in before.keys() {
        if !after.contains_key(p) {
            d.deleted.push(p.clone());
        }
    }
    d
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn added_changed_deleted_and_ignored() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::create_dir_all(root.join("target")).unwrap();
        std::fs::write(root.join("target/x"), "ignored").unwrap();
        std::fs::write(root.join("a.txt"), "one").unwrap();
        std::fs::write(root.join("b.txt"), "two").unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/c.rs"), "fn main(){}").unwrap();
        let before = snapshot(root).unwrap();
        std::fs::write(root.join("a.txt"), "changed").unwrap();
        std::fs::remove_file(root.join("b.txt")).unwrap();
        std::fs::write(root.join("src/c.rs"), "fn main(){}").unwrap();
        std::fs::write(root.join("new.txt"), "hi").unwrap();
        std::fs::write(root.join("target/x"), "changed ignored").unwrap();
        let after = snapshot(root).unwrap();
        let diff = diff(&before, &after);
        assert_eq!(diff.added, vec!["new.txt"]);
        assert_eq!(diff.changed, vec!["a.txt"]);
        assert_eq!(diff.deleted, vec!["b.txt"]);
        assert_eq!(diff.lines(), vec!["A new.txt", "M a.txt", "D b.txt"]);
    }

    #[test]
    fn symlinks_are_not_followed_out_of_project() {
        let d = tempfile::tempdir().unwrap();
        let outside = d.path().join("outside-secret");
        std::fs::write(&outside, "SECRET").unwrap();
        let proj = d.path().join("proj");
        std::fs::create_dir(&proj).unwrap();
        std::os::unix::fs::symlink(&outside, proj.join("link")).unwrap();
        let s = snapshot(&proj).unwrap();
        let e = s.get("link").unwrap();
        assert!(matches!(e.kind, FileKind::Symlink(_)));
        assert_eq!(
            e.hash,
            hex(&Sha256::digest(outside.to_string_lossy().as_bytes()))
        );
    }
}
