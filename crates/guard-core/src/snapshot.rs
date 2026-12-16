//! Project snapshots, undo, restore and timeline.
//!
//! Every run that changes tracked project files keeps a manifest of the
//! project before the run and a content-addressed copy of each file object.
//! Copies use Linux reflinks when the filesystem supports them (Btrfs, XFS),
//! otherwise real copies. The store lives outside the project (under the app
//! data folder), so the boxed agent cannot touch it.

use crate::diff::{self, Diff, FileKind, Snapshot};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_MAX_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_KEEP_DAYS: u64 = 30;

const INDEX_VERSION: u32 = 1;
const MAX_OPS: usize = 1000;
static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotLimits {
    pub max_bytes: u64,
    pub keep_days: u64,
}

impl Default for SnapshotLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            keep_days: DEFAULT_KEEP_DAYS,
        }
    }
}

/// Parse a human size such as `512M`, `2GiB` or `1048576` (bytes).
pub fn parse_size(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty size".into());
    }
    let digits = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return Err(format!("invalid size \"{raw}\""));
    }
    let n: u64 = s[..digits]
        .parse()
        .map_err(|_| format!("invalid size \"{raw}\""))?;
    let unit = s[digits..].trim().to_ascii_lowercase();
    let mult: u64 = match unit.as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        _ => return Err(format!("invalid size unit in \"{raw}\"")),
    };
    n.checked_mul(mult)
        .ok_or_else(|| format!("size too large: \"{raw}\""))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn civil(ms: i64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let secs = ms.div_euclid(1000);
    let millis = ms.rem_euclid(1000) as u32;
    let days = secs.div_euclid(86400);
    let sod = secs.rem_euclid(86400);
    let (h, m, s) = (sod / 3600, (sod % 3600) / 60, sod % 60);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mth = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mth <= 2 { y + 1 } else { y };
    (
        y, mth as u32, d as u32, h as u32, m as u32, s as u32, millis,
    )
}

/// `2026-12-16 13:15:00Z` in UTC.
pub fn format_time_utc(ms: i64) -> String {
    let (y, mth, d, h, m, s, _) = civil(ms);
    format!("{y:04}-{mth:02}-{d:02} {h:02}:{m:02}:{s:02}Z")
}

/// `20261216T131500123Z` in UTC, used as the snapshot id prefix.
fn compact_stamp(ms: i64) -> String {
    let (y, mth, d, h, m, s, millis) = civil(ms);
    format!("{y:04}{mth:02}{d:02}T{h:02}{m:02}{s:02}{millis:03}Z")
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Step {
    id: String,
    seq: u64,
    at: i64,
    agent: String,
    changes: Vec<String>,
    #[serde(default)]
    undone: bool,
    /// Steps that were applied just before this snapshot was taken.
    #[serde(default)]
    applied_before: Vec<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Op {
    at: i64,
    kind: String,
    step_id: String,
    result: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Index {
    version: u32,
    project: String,
    next_seq: u64,
    #[serde(default)]
    steps: Vec<Step>,
    #[serde(default)]
    ops: Vec<Op>,
}

impl Index {
    fn new(project: &Path) -> Self {
        Self {
            version: INDEX_VERSION,
            project: project.to_string_lossy().into_owned(),
            next_seq: 1,
            steps: Vec::new(),
            ops: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct RestoreReport {
    pub kind: &'static str,
    pub step_id: String,
    pub step_at: i64,
    pub changes: Vec<String>,
}

impl RestoreReport {
    pub fn summary(&self) -> String {
        let when = format_time_utc(self.step_at);
        if self.changes.is_empty() {
            format!("restored to {when} ({}) — already matched", self.step_id)
        } else {
            format!(
                "restored to {when} ({}): {} change{}",
                self.step_id,
                self.changes.len(),
                if self.changes.len() == 1 { "" } else { "s" }
            )
        }
    }
}

struct Store {
    dir: PathBuf,
    project: PathBuf,
}

impl Store {
    fn open(root: &Path, project: &Path) -> Result<Self, String> {
        let project =
            fs::canonicalize(project).map_err(|e| format!("project {}: {e}", project.display()))?;
        if !project.is_dir() {
            return Err(format!("project {} is not a folder", project.display()));
        }
        let key = project_key(&project);
        Ok(Self {
            dir: root.join(key),
            project,
        })
    }

    fn index_path(&self) -> PathBuf {
        self.dir.join("index.json")
    }

    fn manifest_path(&self, seq: u64) -> PathBuf {
        self.dir.join("manifests").join(format!("{seq}.json"))
    }

    fn object_path(&self, hash: &str) -> Result<PathBuf, String> {
        if !is_hash(hash) {
            return Err(format!("invalid snapshot object hash \"{hash}\""));
        }
        Ok(self.dir.join("objects").join(&hash[..2]).join(hash))
    }

    fn ensure_dirs(&self) -> Result<(), String> {
        for p in [
            &self.dir,
            &self.dir.join("objects"),
            &self.dir.join("manifests"),
        ] {
            private_dir(p)?;
        }
        Ok(())
    }

    fn load_index(&self) -> Result<Index, String> {
        let path = self.index_path();
        if !path.exists() {
            return Ok(Index::new(&self.project));
        }
        let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let idx: Index = serde_json::from_slice(&bytes)
            .map_err(|e| format!("{}: bad snapshot index: {e}", path.display()))?;
        if idx.version != INDEX_VERSION {
            return Err(format!(
                "{}: unsupported snapshot index version {}",
                path.display(),
                idx.version
            ));
        }
        if idx.project != self.project.to_string_lossy() {
            return Err(format!(
                "{}: snapshot store belongs to another project",
                path.display()
            ));
        }
        let mut seen_seq = HashSet::new();
        let mut seen_id = HashSet::new();
        for s in &idx.steps {
            if s.seq == 0 || !seen_seq.insert(s.seq) || !seen_id.insert(s.id.as_str()) {
                return Err(format!(
                    "{}: duplicate or invalid snapshot id",
                    path.display()
                ));
            }
            if s.id.is_empty() || !s.id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Err(format!("{}: unsafe snapshot id", path.display()));
            }
        }
        Ok(idx)
    }

    fn save_index(&self, idx: &Index) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(idx).map_err(|e| format!("snapshot index: {e}"))?;
        write_atomic(&self.index_path(), &bytes)
    }

    fn load_manifest(&self, seq: u64) -> Result<Snapshot, String> {
        let path = self.manifest_path(seq);
        let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let manifest: Snapshot = serde_json::from_slice(&bytes)
            .map_err(|e| format!("{}: bad snapshot manifest: {e}", path.display()))?;
        for rel in manifest.keys() {
            validate_rel(rel)?;
        }
        Ok(manifest)
    }

    fn store_object(&self, hash: &str, src: &Path) -> Result<(), String> {
        let dst = self.object_path(hash)?;
        if dst.is_file() {
            return Ok(());
        }
        let parent = dst
            .parent()
            .ok_or_else(|| format!("snapshot object path {}", dst.display()))?;
        private_dir(parent)?;
        let tmp = parent.join(format!(
            ".tmp-{}-{}",
            std::process::id(),
            NEXT_TMP.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_file(&tmp);
        let copied = (|| -> io::Result<()> {
            copy_reflink_or_copy(src, &tmp)?;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
            if hash_file(&tmp)? != hash {
                return Err(io::Error::other("file changed while snapshotting"));
            }
            fs::rename(&tmp, &dst)?;
            Ok(())
        })();
        if let Err(e) = copied {
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "cannot copy {} into snapshot store: {e}",
                src.display()
            ));
        }
        Ok(())
    }

    fn store_snapshot(&self, snap: &Snapshot) -> Result<(), String> {
        for (rel, entry) in snap {
            if matches!(entry.kind, FileKind::File) {
                validate_rel(rel)?;
                let src = self.project.join(rel);
                self.store_object(&entry.hash, &src)?;
            }
        }
        Ok(())
    }

    fn referenced(&self, steps: &[Step]) -> (BTreeSet<String>, u64) {
        let mut hashes = BTreeSet::new();
        let mut bytes = 0u64;
        for step in steps {
            if let Ok(manifest) = self.load_manifest(step.seq) {
                for entry in manifest.values() {
                    if matches!(entry.kind, FileKind::File) {
                        hashes.insert(entry.hash.clone());
                    }
                }
            }
            if let Ok(m) = fs::metadata(self.manifest_path(step.seq)) {
                bytes = bytes.saturating_add(m.len());
            }
        }
        for h in &hashes {
            if let Ok(p) = self.object_path(h)
                && let Ok(m) = fs::metadata(p)
            {
                bytes = bytes.saturating_add(m.len());
            }
        }
        (hashes, bytes)
    }

    fn prune_index(&self, idx: &mut Index, now: i64, limits: SnapshotLimits) -> Vec<u64> {
        let mut removed = Vec::new();
        if limits.keep_days > 0 {
            let max_age = limits
                .keep_days
                .saturating_mul(86_400_000)
                .min(i64::MAX as u64) as i64;
            let old = std::mem::take(&mut idx.steps);
            for step in old {
                if now.saturating_sub(step.at) > max_age {
                    removed.push(step.seq);
                } else {
                    idx.steps.push(step);
                }
            }
        }
        loop {
            let (_, bytes) = self.referenced(&idx.steps);
            if bytes <= limits.max_bytes || idx.steps.len() <= 1 {
                break;
            }
            let old = idx.steps.remove(0);
            removed.push(old.seq);
        }
        if idx.ops.len() > MAX_OPS {
            let drop_n = idx.ops.len() - MAX_OPS;
            idx.ops.drain(..drop_n);
        }
        removed
    }

    fn gc_locked(&self, idx: &Index) -> Result<(), String> {
        let (keep, _) = self.referenced(&idx.steps);
        self.gc_with_keep(&keep)
    }

    fn gc_with_keep(&self, keep: &BTreeSet<String>) -> Result<(), String> {
        let objects = self.dir.join("objects");
        let Ok(shards) = fs::read_dir(&objects) else {
            return Ok(());
        };
        for shard in shards.flatten() {
            let p = shard.path();
            if !p.is_dir() {
                continue;
            }
            if let Ok(entries) = fs::read_dir(&p) {
                for e in entries.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if !keep.contains(&name) {
                        let _ = fs::remove_file(e.path());
                    }
                }
            }
            let _ = fs::remove_dir(&p);
        }
        Ok(())
    }

    fn gc_unreferenced(&self) -> Result<(), String> {
        if !self.dir.exists() {
            return Ok(());
        }
        let _lock = lock_store(&self.dir)?;
        let idx = self.load_index()?;
        self.gc_locked(&idx)
    }

    /// Collect old objects but keep this run's baseline cached for the next run.
    fn gc_unreferenced_keep(&self, baseline: &Snapshot) -> Result<(), String> {
        if !self.dir.exists() {
            return Ok(());
        }
        let _lock = lock_store(&self.dir)?;
        let idx = self.load_index()?;
        let (mut keep, _) = self.referenced(&idx.steps);
        for entry in baseline.values() {
            if matches!(entry.kind, FileKind::File) {
                keep.insert(entry.hash.clone());
            }
        }
        self.gc_with_keep(&keep)
    }

    fn validate_manifest(&self, manifest: &Snapshot) -> Result<(), String> {
        for (rel, entry) in manifest {
            validate_rel(rel)?;
            match &entry.kind {
                FileKind::Dir => {}
                FileKind::Symlink(target) => {
                    if !is_hash(&entry.hash)
                        || entry.hash != hex(&Sha256::digest(target.as_bytes()))
                    {
                        return Err(format!("snapshot manifest is corrupt at {rel}"));
                    }
                }
                FileKind::File => {
                    let obj = self.object_path(&entry.hash)?;
                    let meta = fs::metadata(&obj)
                        .map_err(|e| format!("snapshot object {} missing: {e}", entry.hash))?;
                    if !meta.is_file() {
                        return Err(format!("snapshot object {} is not a file", entry.hash));
                    }
                    let got = hash_file(&obj)
                        .map_err(|e| format!("snapshot object {}: {e}", entry.hash))?;
                    if got != entry.hash {
                        return Err(format!("snapshot object {} is corrupt", entry.hash));
                    }
                }
            }
        }
        Ok(())
    }

    fn restore_manifest(&self, manifest: &Snapshot) -> Result<Vec<String>, String> {
        // Check every object before touching the project.
        self.validate_manifest(manifest)?;
        let current = diff::snapshot(&self.project)
            .map_err(|e| format!("cannot read project before restore: {e}"))?;
        let changes = diff::diff(&current, manifest).lines();
        if &current == manifest {
            return Ok(Vec::new());
        }

        // Remove things that are gone in the target or changed kind.
        let mut removals: Vec<String> = Vec::new();
        for (rel, cur) in &current {
            match manifest.get(rel) {
                None => removals.push(rel.clone()),
                Some(t) if !same_kind(&cur.kind, &t.kind) => removals.push(rel.clone()),
                Some(_) => {}
            }
        }
        removals.sort_by(|a, b| {
            depth(b)
                .cmp(&depth(a))
                .then_with(|| b.as_str().cmp(a.as_str()))
        });
        for rel in &removals {
            validate_rel(rel)?;
            let p = self.project.join(rel);
            match fs::symlink_metadata(&p) {
                Ok(_) => {
                    make_parent_writable(&self.project, &p);
                    remove_path(&p)
                        .map_err(|e| format!("cannot remove {} for restore: {e}", p.display()))?;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{}: {e}", p.display())),
            }
        }

        // Recreate directories, links and files, parents before children.
        let mut entries: Vec<(&String, &diff::FileEntry)> = manifest.iter().collect();
        entries.sort_by(|a, b| depth(a.0).cmp(&depth(b.0)).then_with(|| a.0.cmp(b.0)));
        for (rel, entry) in &entries {
            let p = self.project.join(rel);
            match &entry.kind {
                FileKind::Dir => {
                    ensure_parents(&self.project, rel)?;
                    match fs::symlink_metadata(&p) {
                        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                            return Err(format!("{} is not a folder after cleanup", p.display()));
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            fs::create_dir(&p)
                                .map_err(|e| format!("cannot recreate {}: {e}", p.display()))?;
                            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o700));
                        }
                        Err(e) => return Err(format!("{}: {e}", p.display())),
                    }
                }
                FileKind::Symlink(target) => {
                    if let Some(cur) = current.get(*rel)
                        && matches!(&cur.kind, FileKind::Symlink(t) if t == target)
                    {
                        continue;
                    }
                    ensure_parents(&self.project, rel)?;
                    make_parent_writable(&self.project, &p);
                    if let Ok(m) = fs::symlink_metadata(&p) {
                        if m.is_dir() && !m.file_type().is_symlink() {
                            return Err(format!("{} is a folder after cleanup", p.display()));
                        }
                        let _ = fs::remove_file(&p);
                    }
                    symlink(target, &p)
                        .map_err(|e| format!("cannot restore link {}: {e}", p.display()))?;
                }
                FileKind::File => {
                    if let Some(cur) = current.get(*rel)
                        && matches!(cur.kind, FileKind::File)
                        && cur.hash == entry.hash
                        && cur.mode == entry.mode
                    {
                        continue;
                    }
                    validate_rel(rel)?;
                    ensure_parents(&self.project, rel)?;
                    make_parent_writable(&self.project, &p);
                    let obj = self.object_path(&entry.hash)?;
                    let tmp = self.project.join(format!(
                        ".guard-restore-{}-{}",
                        std::process::id(),
                        NEXT_TMP.fetch_add(1, Ordering::Relaxed)
                    ));
                    // Put the temp file beside the target when possible, so
                    // the final rename stays on one filesystem.
                    let tmp = p
                        .parent()
                        .map(|d| d.join(tmp.file_name().unwrap_or_default()))
                        .unwrap_or(tmp);
                    let _ = fs::remove_file(&tmp);
                    let done = (|| -> io::Result<()> {
                        copy_reflink_or_copy(&obj, &tmp)?;
                        fs::set_permissions(&tmp, fs::Permissions::from_mode(entry.mode & 0o777))?;
                        fs::rename(&tmp, &p)?;
                        Ok(())
                    })();
                    if let Err(e) = done {
                        let _ = fs::remove_file(&tmp);
                        return Err(format!("cannot restore {}: {e}", p.display()));
                    }
                }
            }
        }

        // Apply folder permissions last, deepest first, so read-only folders
        // do not block restoring their contents.
        let mut dirs: Vec<(&String, &diff::FileEntry)> = manifest
            .iter()
            .filter(|(_, e)| matches!(e.kind, FileKind::Dir))
            .collect();
        dirs.sort_by(|a, b| depth(b.0).cmp(&depth(a.0)).then_with(|| b.0.cmp(a.0)));
        for (rel, entry) in dirs {
            let p = self.project.join(rel);
            fs::set_permissions(&p, fs::Permissions::from_mode(entry.mode & 0o777))
                .map_err(|e| format!("cannot restore mode of {}: {e}", p.display()))?;
        }
        Ok(changes)
    }
}

/// A baseline snapshot taken before a run; committed only if files changed.
pub struct Pending {
    store: Store,
    before: Snapshot,
    limits: SnapshotLimits,
    done: bool,
}

impl Pending {
    pub fn before(&self) -> &Snapshot {
        &self.before
    }

    /// Finish the run: if `diff` is non-empty, save a timeline step and return
    /// its snapshot id. An unchanged run leaves no step.
    pub fn finish(mut self, agent: &str, diff: &Diff) -> Result<Option<String>, String> {
        if diff.is_empty() {
            // Keep the baseline objects cached for the next run; older
            // unreferenced objects are collected now.
            let _ = self.store.gc_unreferenced_keep(&self.before);
            self.done = true;
            return Ok(None);
        }
        self.store.ensure_dirs()?;
        let _lock = lock_store(&self.store.dir)?;
        let mut idx = self.store.load_index()?;
        let seq = idx
            .next_seq
            .max(idx.steps.iter().map(|s| s.seq + 1).max().unwrap_or(1));
        let at = now_ms();
        let id = format!("{}-{seq}", compact_stamp(at));
        let applied_before = idx
            .steps
            .iter()
            .filter(|s| !s.undone)
            .map(|s| s.seq)
            .collect();
        write_json_atomic(&self.store.manifest_path(seq), &self.before)?;
        idx.steps.push(Step {
            id: id.clone(),
            seq,
            at,
            agent: agent.to_string(),
            changes: diff.lines(),
            undone: false,
            applied_before,
        });
        idx.next_seq = seq + 1;
        let removed = self.store.prune_index(&mut idx, at, self.limits);
        self.store.save_index(&idx)?;
        for seq in removed {
            let _ = fs::remove_file(self.store.manifest_path(seq));
        }
        self.store.gc_locked(&idx)?;
        self.done = true;
        Ok(Some(id))
    }

    pub fn discard(mut self) {
        let _ = self.store.gc_unreferenced();
        self.done = true;
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.store.gc_unreferenced();
        }
    }
}

/// Take the baseline snapshot for a run before the agent starts.
pub fn begin(root: &Path, project: &Path, limits: SnapshotLimits) -> Result<Pending, String> {
    let store = Store::open(root, project)?;
    let before = diff::snapshot(&store.project)
        .map_err(|e| format!("cannot read project for snapshot: {e}"))?;
    store.ensure_dirs()?;
    store.store_snapshot(&before)?;
    Ok(Pending {
        store,
        before,
        limits,
        done: false,
    })
}

/// Go back one step: restore the state before the latest applied run.
pub fn undo(root: &Path, project: &Path) -> Result<RestoreReport, String> {
    let store = Store::open(root, project)?;
    if !store.index_path().exists() {
        return Err(format!(
            "guard undo: no snapshots recorded for {}",
            store.project.display()
        ));
    }
    let _lock = lock_store(&store.dir)?;
    let mut idx = store.load_index()?;
    let pos = idx
        .steps
        .iter()
        .rposition(|s| !s.undone)
        .ok_or_else(|| "guard undo: nothing to undo".to_string())?;
    let (seq, id, at) = {
        let s = &idx.steps[pos];
        (s.seq, s.id.clone(), s.at)
    };
    let manifest = store.load_manifest(seq)?;
    let changes = store.restore_manifest(&manifest)?;
    idx.steps[pos].undone = true;
    idx.ops.push(Op {
        at: now_ms(),
        kind: "undo".into(),
        step_id: id.clone(),
        result: summarize_changes(&changes),
    });
    if idx.ops.len() > MAX_OPS {
        let drop_n = idx.ops.len() - MAX_OPS;
        idx.ops.drain(..drop_n);
    }
    store.save_index(&idx)?;
    Ok(RestoreReport {
        kind: "undo",
        step_id: id,
        step_at: at,
        changes,
    })
}

/// Restore the project to the state before the moment named by `query`
/// (snapshot id, id prefix, sequence number or UTC time/date).
pub fn restore(root: &Path, project: &Path, query: &str) -> Result<RestoreReport, String> {
    let store = Store::open(root, project)?;
    if !store.index_path().exists() {
        return Err(format!(
            "guard restore: no snapshots recorded for {}",
            store.project.display()
        ));
    }
    let _lock = lock_store(&store.dir)?;
    let mut idx = store.load_index()?;
    let pos = find_step(&idx, query)?;
    let (seq, id, at) = {
        let s = &idx.steps[pos];
        (s.seq, s.id.clone(), s.at)
    };
    let manifest = store.load_manifest(seq)?;
    let changes = store.restore_manifest(&manifest)?;
    let applied_before = idx.steps[pos].applied_before.clone();
    for (i, s) in idx.steps.iter_mut().enumerate() {
        s.undone = if i < pos {
            !applied_before.contains(&s.seq)
        } else {
            true
        };
    }
    idx.ops.push(Op {
        at: now_ms(),
        kind: "restore".into(),
        step_id: id.clone(),
        result: summarize_changes(&changes),
    });
    if idx.ops.len() > MAX_OPS {
        let drop_n = idx.ops.len() - MAX_OPS;
        idx.ops.drain(..drop_n);
    }
    store.save_index(&idx)?;
    Ok(RestoreReport {
        kind: "restore",
        step_id: id,
        step_at: at,
        changes,
    })
}

/// One snapshot step shown in the window timeline (public view of the index).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotStep {
    pub id: String,
    pub seq: u64,
    pub at: i64,
    pub agent: String,
    pub changes: Vec<String>,
    pub undone: bool,
}

/// One undo or restore action in the snapshot timeline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotOp {
    pub at: i64,
    pub kind: String,
    pub step_id: String,
    pub result: String,
}

/// Snapshots and actions for a project as data (for the window).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotHistory {
    pub project: String,
    pub steps: Vec<SnapshotStep>,
    pub ops: Vec<SnapshotOp>,
}

/// Like [`history`], but structured; `None` when the project has no snapshots yet.
pub fn history_data(root: &Path, project: &Path) -> Result<Option<SnapshotHistory>, String> {
    let store = Store::open(root, project)?;
    if !store.index_path().exists() {
        return Ok(None);
    }
    let idx = store.load_index()?;
    Ok(Some(SnapshotHistory {
        project: idx.project,
        steps: idx
            .steps
            .iter()
            .map(|s| SnapshotStep {
                id: s.id.clone(),
                seq: s.seq,
                at: s.at,
                agent: s.agent.clone(),
                changes: s.changes.clone(),
                undone: s.undone,
            })
            .collect(),
        ops: idx
            .ops
            .iter()
            .map(|o| SnapshotOp {
                at: o.at,
                kind: o.kind.clone(),
                step_id: o.step_id.clone(),
                result: o.result.clone(),
            })
            .collect(),
    }))
}

/// Timeline of snapshots and undo/restore actions for the current project.
pub fn history(root: &Path, project: &Path) -> Result<String, String> {
    let store = Store::open(root, project)?;
    if !store.index_path().exists() {
        return Ok(format!("no snapshots yet for {}", store.project.display()));
    }
    let idx = store.load_index()?;
    if idx.steps.is_empty() && idx.ops.is_empty() {
        return Ok(format!("no snapshots yet for {}", store.project.display()));
    }
    let mut out = format!("project: {}\n", store.project.display());
    if !idx.steps.is_empty() {
        out.push_str(
            "seq  time                  state    id                              changes\n",
        );
        for s in &idx.steps {
            let state = if s.undone { "undone" } else { "applied" };
            out.push_str(&format!(
                "{:<4} {:<21} {:<8} {:<31} {}\n",
                s.seq,
                format_time_utc(s.at),
                state,
                s.id,
                s.changes.join(", ")
            ));
        }
    }
    if !idx.ops.is_empty() {
        out.push_str("\nactions:\n");
        for op in &idx.ops {
            out.push_str(&format!(
                "{}  {}  -> {}  {}\n",
                format_time_utc(op.at),
                op.kind,
                op.step_id,
                op.result
            ));
        }
    }
    Ok(out)
}

fn find_step(idx: &Index, query: &str) -> Result<usize, String> {
    let q = query.trim();
    if q.is_empty() {
        return Err("guard restore: a snapshot id or time is required".into());
    }
    if let Ok(seq) = q.parse::<u64>()
        && let Some(pos) = idx.steps.iter().position(|s| s.seq == seq)
    {
        return Ok(pos);
    }
    let qn = normalize_time_query(q);
    let mut matches: Vec<usize> = Vec::new();
    for (i, s) in idx.steps.iter().enumerate() {
        let id_low = s.id.to_ascii_lowercase();
        let q_low = q.to_ascii_lowercase();
        let mut hit = s.id == q || id_low.starts_with(&q_low);
        if !hit && !qn.is_empty() {
            let compact = compact_stamp(s.at);
            let iso = format_time_utc(s.at);
            let date = &compact[..8];
            let candidates = [
                normalize_time_query(&s.id),
                normalize_time_query(&compact),
                normalize_time_query(&iso),
                normalize_time_query(&iso.replace(' ', "T")),
                normalize_time_query(date),
            ];
            hit = candidates
                .iter()
                .any(|c| !c.is_empty() && c.starts_with(&qn));
        }
        if hit {
            matches.push(i);
        }
    }
    match matches.as_slice() {
        [one] => Ok(*one),
        [] => Err(format!(
            "guard restore: no snapshot at \"{query}\" (run `guard history`)"
        )),
        many => {
            let ids: Vec<&str> = many.iter().map(|i| idx.steps[*i].id.as_str()).collect();
            Err(format!(
                "guard restore: \"{query}\" is ambiguous (matches {})",
                ids.join(", ")
            ))
        }
    }
}

fn normalize_time_query(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

fn summarize_changes(changes: &[String]) -> String {
    if changes.is_empty() {
        "already matched snapshot".into()
    } else {
        changes.join(", ")
    }
}

fn same_kind(a: &FileKind, b: &FileKind) -> bool {
    matches!(
        (a, b),
        (FileKind::File, FileKind::File)
            | (FileKind::Dir, FileKind::Dir)
            | (FileKind::Symlink(_), FileKind::Symlink(_))
    )
}

fn depth(rel: &str) -> usize {
    Path::new(rel).components().count()
}

fn validate_rel(rel: &str) -> Result<(), String> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\0') {
        return Err(format!("unsafe snapshot path \"{rel}\""));
    }
    for c in Path::new(rel).components() {
        if !matches!(c, Component::Normal(_)) {
            return Err(format!("unsafe snapshot path \"{rel}\""));
        }
    }
    Ok(())
}

fn ensure_parents(project: &Path, rel: &str) -> Result<(), String> {
    let path = Path::new(rel);
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    let mut cur = project.to_path_buf();
    for comp in parent.components() {
        let Component::Normal(name) = comp else {
            return Err(format!("unsafe snapshot path \"{rel}\""));
        };
        cur.push(name);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(format!(
                    "refusing to restore through symlink {}",
                    cur.display()
                ));
            }
            Ok(m) if m.is_dir() => {}
            Ok(_) => {
                return Err(format!(
                    "refusing to restore under non-folder {}",
                    cur.display()
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .map_err(|e| format!("cannot create {}: {e}", cur.display()))?;
                let _ = fs::set_permissions(&cur, fs::Permissions::from_mode(0o700));
            }
            Err(e) => return Err(format!("{}: {e}", cur.display())),
        }
    }
    Ok(())
}

/// Make the tracked parent folders writable for a file operation; final
/// folder modes are restored from the manifest at the end.
fn make_parent_writable(project: &Path, path: &Path) {
    let mut cur = path.parent();
    while let Some(p) = cur {
        if p == project || !p.starts_with(project) {
            break;
        }
        if let Ok(m) = fs::symlink_metadata(p)
            && m.is_dir()
            && !m.file_type().is_symlink()
        {
            let mode = m.permissions().mode() & 0o777;
            if mode & 0o700 != 0o700 {
                let _ = fs::set_permissions(p, fs::Permissions::from_mode(mode | 0o700));
            }
        }
        cur = p.parent();
    }
}

fn remove_path(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return fs::remove_file(path);
    }
    // A read-only folder still allows its owner to chmod it first.
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    for entry in fs::read_dir(path)? {
        remove_path(&entry?.path())?;
    }
    fs::remove_dir(path)
}

fn private_dir(path: &Path) -> Result<(), String> {
    if path.is_dir() {
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    Ok(())
}

struct StoreLock {
    _file: File,
}

fn lock_store(dir: &Path) -> Result<StoreLock, String> {
    private_dir(dir)?;
    let path = dir.join(".lock");
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let r = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if r != 0 {
        return Err(format!(
            "cannot lock snapshot store: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(StoreLock { _file: file })
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("bad path {}", path.display()))?;
    private_dir(parent)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let tmp = parent.join(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        NEXT_TMP.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_file(&tmp);
    let done = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(e) = done {
        let _ = fs::remove_file(&tmp);
        return Err(format!("{}: {e}", path.display()));
    }
    Ok(())
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let bytes = serde_json::to_vec(value).map_err(|e| format!("{}: {e}", path.display()))?;
    write_atomic(path, &bytes)
}

fn project_key(project: &Path) -> String {
    let digest = hex(&Sha256::digest(project.to_string_lossy().as_bytes()));
    digest[..16].to_string()
}

fn is_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn hash_file(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

fn copy_reflink_or_copy(src: &Path, dst: &Path) -> io::Result<()> {
    match reflink(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            let _ = fs::remove_file(dst);
            fs::copy(src, dst).map(|_| ())
        }
    }
}

#[cfg(target_os = "linux")]
fn reflink(src: &Path, dst: &Path) -> io::Result<()> {
    const FICLONE: libc::c_ulong = 0x4004_9409;
    let s = File::open(src)?;
    let d = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)?;
    let r = unsafe { libc::ioctl(d.as_raw_fd(), FICLONE, s.as_raw_fd() as libc::c_int) };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn reflink(src: &Path, dst: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let s = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad source path"))?;
    let d = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad target path"))?;
    let r = unsafe { libc::clonefile(s.as_ptr(), d.as_ptr(), 0) };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn reflink(_src: &Path, _dst: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "reflink is not supported on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn setup() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        let store = root.path().join("snapshots");
        fs::create_dir_all(project.join("work/sub")).unwrap();
        fs::write(project.join("README.md"), "initial\n").unwrap();
        fs::write(project.join("work/a.txt"), "alpha\n").unwrap();
        fs::write(project.join("work/sub/b.txt"), "beta\n").unwrap();
        fs::write(project.join("work/empty"), b"").unwrap();
        fs::write(project.join("work/bin.dat"), [0u8, 1, 2, 255, 0, 42]).unwrap();
        fs::write(project.join("work/run.sh"), "#!/bin/sh\necho hi\n").unwrap();
        fs::set_permissions(
            project.join("work/run.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::create_dir(project.join("work/emptydir")).unwrap();
        symlink("a.txt", project.join("work/link")).unwrap();
        (root, project, store)
    }

    #[test]
    fn deleted_folder_comes_back_on_undo() {
        let (root, project, store_root) = setup();
        let pending = begin(&store_root, &project, SnapshotLimits::default()).unwrap();
        fs::remove_dir_all(project.join("work")).unwrap();
        fs::write(project.join("README.md"), "changed\n").unwrap();
        let after = diff::snapshot(&project).unwrap();
        let d = diff::diff(pending.before(), &after);
        let id = pending.finish("sh -c rm -rf work", &d).unwrap().unwrap();
        assert!(!project.join("work").exists());

        let rep = undo(&store_root, &project).unwrap();
        assert_eq!(rep.kind, "undo");
        assert_eq!(rep.step_id, id);
        assert!(rep.changes.iter().any(|l| l.contains("work/a.txt")));
        assert_eq!(
            fs::read_to_string(project.join("work/a.txt")).unwrap(),
            "alpha\n"
        );
        assert_eq!(
            fs::read_to_string(project.join("work/sub/b.txt")).unwrap(),
            "beta\n"
        );
        assert_eq!(
            fs::read(project.join("work/bin.dat")).unwrap(),
            [0, 1, 2, 255, 0, 42]
        );
        assert_eq!(fs::metadata(project.join("work/empty")).unwrap().len(), 0);
        assert!(project.join("work/emptydir").is_dir());
        assert_eq!(
            fs::read_link(project.join("work/link")).unwrap(),
            PathBuf::from("a.txt")
        );
        assert_eq!(
            fs::metadata(project.join("work/run.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            fs::read_to_string(project.join("README.md")).unwrap(),
            "initial\n"
        );
        let h = history(&store_root, &project).unwrap();
        assert!(h.contains("undone"), "{h}");
        assert!(undo(&store_root, &project).is_err());
        drop(root);
    }

    #[test]
    fn steps_undo_one_by_one_and_restore_by_id_or_time() {
        let (root, project, store_root) = setup();
        let limits = SnapshotLimits::default();

        let p1 = begin(&store_root, &project, limits).unwrap();
        fs::write(project.join("README.md"), "v1\n").unwrap();
        let d1 = diff::diff(p1.before(), &diff::snapshot(&project).unwrap());
        let id1 = p1.finish("agent1", &d1).unwrap().unwrap();

        let p2 = begin(&store_root, &project, limits).unwrap();
        fs::write(project.join("new.txt"), "new\n").unwrap();
        fs::remove_file(project.join("work/a.txt")).unwrap();
        let d2 = diff::diff(p2.before(), &diff::snapshot(&project).unwrap());
        let id2 = p2.finish("agent2", &d2).unwrap().unwrap();

        // Undo step 2: new file gone, removed file back, v1 kept.
        undo(&store_root, &project).unwrap();
        assert!(!project.join("new.txt").exists());
        assert_eq!(
            fs::read_to_string(project.join("work/a.txt")).unwrap(),
            "alpha\n"
        );
        assert_eq!(
            fs::read_to_string(project.join("README.md")).unwrap(),
            "v1\n"
        );

        // Restore to before step 1 by its id: initial contents.
        let rep = restore(&store_root, &project, &id1).unwrap();
        assert_eq!(rep.kind, "restore");
        assert_eq!(
            fs::read_to_string(project.join("README.md")).unwrap(),
            "initial\n"
        );

        // Restore back to before step 2 (state after step 1) by sequence.
        let rep = restore(&store_root, &project, "2").unwrap();
        assert_eq!(rep.step_id, id2);
        assert_eq!(
            fs::read_to_string(project.join("README.md")).unwrap(),
            "v1\n"
        );
        assert!(!project.join("new.txt").exists());
        // Step 1 is still applied, so a plain undo now goes back to step 1.
        undo(&store_root, &project).unwrap();
        assert_eq!(
            fs::read_to_string(project.join("README.md")).unwrap(),
            "initial\n"
        );

        // The timeline still knows both steps.
        let h = history(&store_root, &project).unwrap();
        assert!(
            h.contains(&id1) && h.contains(&id2) && h.contains("restore"),
            "{h}"
        );
        drop(root);
    }

    #[test]
    fn unchanged_run_leaves_no_step_and_tampered_manifest_path_is_refused() {
        let (root, project, store_root) = setup();
        let pending = begin(&store_root, &project, SnapshotLimits::default()).unwrap();
        let before = pending.before().clone();
        let d = diff::diff(&before, &before);
        assert!(pending.finish("agent", &d).unwrap().is_none());
        let h = history(&store_root, &project).unwrap();
        assert!(h.contains("no snapshots yet"), "{h}");

        // A run that changes a file creates a step; a corrupt manifest path
        // must not let restore escape the project.
        let p = begin(&store_root, &project, SnapshotLimits::default()).unwrap();
        fs::write(project.join("README.md"), "v2\n").unwrap();
        let d = diff::diff(p.before(), &diff::snapshot(&project).unwrap());
        let id = p.finish("agent", &d).unwrap().unwrap();
        let store = Store::open(&store_root, &project).unwrap();
        let mut manifest = store.load_manifest(1).unwrap();
        manifest.insert(
            "../escape.txt".into(),
            diff::FileEntry {
                kind: FileKind::File,
                hash: "0".repeat(64),
                mode: 0o644,
            },
        );
        write_json_atomic(&store.manifest_path(1), &manifest).unwrap();
        let err = restore(&store_root, &project, &id).unwrap_err();
        assert!(err.contains("unsafe snapshot path"), "{err}");
        assert!(!root.path().join("escape.txt").exists());
        drop(root);
    }

    #[test]
    fn missing_or_corrupt_object_fails_before_changing_project() {
        let (root, project, store_root) = setup();
        let pending = begin(&store_root, &project, SnapshotLimits::default()).unwrap();
        fs::remove_dir_all(project.join("work")).unwrap();
        let d = diff::diff(pending.before(), &diff::snapshot(&project).unwrap());
        pending.finish("agent", &d).unwrap();
        let store = Store::open(&store_root, &project).unwrap();
        let manifest = store.load_manifest(1).unwrap();
        let hash = manifest.get("work/a.txt").map(|e| e.hash.clone()).unwrap();
        fs::remove_file(store.object_path(&hash).unwrap()).unwrap();
        let err = undo(&store_root, &project).unwrap_err();
        assert!(err.contains("missing"), "{err}");
        assert!(!project.join("work").exists());
        drop(root);
    }

    #[test]
    fn size_limit_prunes_old_snapshots_and_keeps_the_newest() {
        let (root, project, store_root) = setup();
        let limits = SnapshotLimits {
            max_bytes: 100,
            keep_days: 30,
        };
        for i in 0..3 {
            let p = begin(&store_root, &project, limits).unwrap();
            fs::write(project.join("README.md"), format!("version {i}\n")).unwrap();
            let d = diff::diff(p.before(), &diff::snapshot(&project).unwrap());
            p.finish("agent", &d).unwrap();
        }
        let store = Store::open(&store_root, &project).unwrap();
        let idx = store.load_index().unwrap();
        assert_eq!(idx.steps.len(), 1);
        assert_eq!(idx.steps[0].seq, 3);
        assert!(!store.manifest_path(1).exists());
        assert!(!store.manifest_path(2).exists());
        assert!(store.manifest_path(3).exists());
        // The newest snapshot is still restorable.
        undo(&store_root, &project).unwrap();
        assert_eq!(
            fs::read_to_string(project.join("README.md")).unwrap(),
            "version 1\n"
        );
        drop(root);
    }

    #[test]
    fn history_data_exposes_steps_and_actions() {
        let (root, project, store_root) = setup();
        assert_eq!(history_data(&store_root, &project).unwrap(), None);
        let p = begin(&store_root, &project, SnapshotLimits::default()).unwrap();
        fs::remove_dir_all(project.join("work")).unwrap();
        let d = diff::diff(p.before(), &diff::snapshot(&project).unwrap());
        let id = p.finish("sh", &d).unwrap().unwrap();
        undo(&store_root, &project).unwrap();
        let h = history_data(&store_root, &project).unwrap().unwrap();
        assert_eq!(h.steps.len(), 1);
        assert_eq!(h.steps[0].id, id);
        assert!(h.steps[0].undone);
        assert!(!h.steps[0].agent.is_empty());
        assert_eq!(h.ops.len(), 1);
        assert_eq!(h.ops[0].kind, "undo");
        drop(root);
    }

    #[test]
    fn parse_size_units() {
        assert_eq!(parse_size("512M").unwrap(), 512 * 1024 * 1024);
        assert_eq!(parse_size("2 GiB").unwrap(), 2 * 1024 * 1024 * 1024);
        assert_eq!(parse_size("1048576").unwrap(), 1048576);
        assert!(parse_size("").is_err());
        assert!(parse_size("12T").is_err());
        assert!(parse_size("-1M").is_err());
    }
}
