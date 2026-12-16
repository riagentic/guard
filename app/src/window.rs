//! The guard desktop window and tray: waiting questions answered in the
//! window, a live record timeline, the network map, snapshot timeline with
//! undo/restore buttons and the score.
//!
//! The window runs under its own aio-rs data root (`<main data>/window`) so
//! CLI sessions on the main record and the window can run at the same time.
//! The CLI writes `<main data>/timeline.json` on every record change; the
//! window polls it and the snapshot store. Undo/restore/score run the guard
//! CLI as a subprocess on the main data root, so they use the same record
//! chain and approvals as the terminal.

use aio::ui::prelude::*;
use aio::{Door, serde_json};
use guard_core::approval::{ASK_TIMEOUT, Answer, RULE_AFTER, WindowReply, WindowRequest};
use guard_core::record::RecordEntry;
use guard_core::snapshot::{self, SnapshotHistory};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const SOCKET_NAME: &str = "window-approve.sock";
pub const TIMELINE_NAME: &str = "timeline.json";

const POLL_MS: u64 = 350;
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_REPLY_BYTES: usize = 64 * 1024;

// ---------------------------------------------------------------- context

pub struct Context {
    pub main_data: PathBuf,
    pub main_root: PathBuf,
    pub project: PathBuf,
    pub exe: PathBuf,
    pub server: Option<Arc<ApprovalServer>>,
}

static CONTEXT: OnceLock<Context> = OnceLock::new();

fn ctx() -> Option<&'static Context> {
    CONTEXT.get()
}

pub fn install_context(ctx: Context) -> bool {
    CONTEXT.set(ctx).is_ok()
}

// ----------------------------------------------------- timeline export

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct RecordFile {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    entries: Vec<RecordEntry>,
}

/// Write the record's JSON form for the window (same shape as `guard log --json`).
pub fn write_timeline(path: &Path, entries: &[RecordEntry]) {
    let (json, _ok) = guard::log_report(entries, true);
    let _ = write_private_atomic(path, json.as_bytes());
}

/// Read the record from an aio source and export it for the window.
pub fn export_from(src: &aio::Source<guard::Session>, path: &Path) {
    let entries = src.read(|s| s.entries.clone());
    write_timeline(path, &entries);
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, bytes)?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, path)
}

// ------------------------------------------------- window approval server

struct Pending {
    id: u64,
    request: WindowRequest,
    reply: Option<WindowReply>,
}

struct Shared {
    pending: Mutex<Option<Pending>>,
    cv: Condvar,
    stop: AtomicBool,
    next_id: AtomicU64,
    timeout: Duration,
}

/// One waiting question as the window shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingView {
    pub id: u64,
    pub request: WindowRequest,
}

/// Local Unix-socket approver served by the window. The CLI connects with
/// [`WindowApprover`]; every timeout, stop, malformed request or second
/// concurrent request fails closed (never / no).
pub struct ApprovalServer {
    path: PathBuf,
    shared: Arc<Shared>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl ApprovalServer {
    pub fn start(path: &Path) -> io::Result<Self> {
        Self::start_with_timeout(path, ASK_TIMEOUT)
    }

    pub(crate) fn start_with_timeout(path: &Path, timeout: Duration) -> io::Result<Self> {
        let _ = fs::remove_file(path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        let listener = UnixListener::bind(path)?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        listener.set_nonblocking(true)?;
        let shared = Arc::new(Shared {
            pending: Mutex::new(None),
            cv: Condvar::new(),
            stop: AtomicBool::new(false),
            next_id: AtomicU64::new(1),
            timeout,
        });
        let thread_shared = shared.clone();
        let handle = std::thread::spawn(move || accept_loop(listener, thread_shared));
        Ok(Self {
            path: path.to_path_buf(),
            shared,
            handle: Mutex::new(Some(handle)),
        })
    }

    /// The question currently waiting for a person, if any.
    pub fn pending(&self) -> Option<PendingView> {
        let guard = self
            .shared
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .as_ref()
            .filter(|p| p.reply.is_none())
            .map(|p| PendingView {
                id: p.id,
                request: p.request.clone(),
            })
    }

    /// Stop serving and remove the socket (also called by `Drop`).
    pub fn close(&self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        self.shared.cv.notify_all();
        // Wake the non-blocking accept loop promptly.
        let _ = UnixStream::connect(&self.path);
        if let Ok(mut h) = self.handle.lock()
            && let Some(h) = h.take()
        {
            let _ = h.join();
        }
        let _ = fs::remove_file(&self.path);
    }

    /// Answer the waiting question with `id`; stale or duplicate clicks do nothing.
    pub fn answer(&self, id: u64, reply: WindowReply) -> bool {
        let mut guard = self
            .shared
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(p) = guard.as_mut()
            && p.id == id
            && p.reply.is_none()
        {
            p.reply = Some(reply);
            self.shared.cv.notify_all();
            return true;
        }
        false
    }
}

impl Drop for ApprovalServer {
    fn drop(&mut self) {
        self.close();
    }
}

fn accept_loop(listener: UnixListener, shared: Arc<Shared>) {
    while !shared.stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let shared = shared.clone();
                std::thread::spawn(move || {
                    let _ = handle_connection(stream, shared);
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn handle_connection(mut stream: UnixStream, shared: Arc<Shared>) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.contains(&b'\n') || buf.len() > MAX_REQUEST_BYTES {
            break;
        }
    }
    if buf.len() > MAX_REQUEST_BYTES {
        return Ok(());
    }
    let Ok(req) = serde_json::from_slice::<WindowRequest>(&buf) else {
        return Ok(());
    };

    let id = shared.next_id.fetch_add(1, Ordering::SeqCst);
    let deadline = Instant::now() + shared.timeout;
    let reply = {
        let mut guard = shared.pending.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_some() || shared.stop.load(Ordering::SeqCst) {
            WindowReply::fail_closed(&req)
        } else {
            *guard = Some(Pending {
                id,
                request: req.clone(),
                reply: None,
            });
            let resolved = loop {
                if let Some(p) = guard.as_mut().filter(|p| p.id == id)
                    && let Some(r) = p.reply.take()
                {
                    break r;
                }
                if guard.as_ref().is_none_or(|p| p.id != id) {
                    break WindowReply::fail_closed(&req);
                }
                if shared.stop.load(Ordering::SeqCst) || Instant::now() >= deadline {
                    break WindowReply::fail_closed(&req);
                }
                let left = deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(200));
                let res = shared.cv.wait_timeout(guard, left);
                guard = res.unwrap_or_else(|e| e.into_inner()).0;
            };
            if guard.as_ref().is_some_and(|p| p.id == id) {
                *guard = None;
            }
            resolved
        }
    };
    let out = serde_json::to_vec(&reply).unwrap_or_else(|_| b"{}".to_vec());
    if out.len() <= MAX_REPLY_BYTES {
        stream.write_all(&out)?;
        stream.write_all(b"\n")?;
        stream.flush()?;
    }
    let _ = stream.shutdown(Shutdown::Write);
    Ok(())
}

// ---------------------------------------------------- window UI state

#[derive(Clone, Debug, PartialEq, Eq)]
struct TimelineView {
    exists: bool,
    ok: bool,
    error: Option<String>,
    parse_error: Option<String>,
    entries: Vec<RecordEntry>,
}

impl Default for TimelineView {
    fn default() -> Self {
        Self {
            exists: false,
            ok: true,
            error: None,
            parse_error: None,
            entries: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HostSummary {
    host: String,
    allow: u32,
    ask: u32,
    block: u32,
    last_decision: String,
    last_rule: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct UiData {
    timeline: TimelineView,
    hosts: Vec<HostSummary>,
    snapshots: Option<SnapshotHistory>,
    snapshots_error: Option<String>,
    pending: Option<PendingView>,
}

fn load_ui() -> UiData {
    let Some(ctx) = ctx() else {
        return UiData::default();
    };
    let timeline = load_timeline(&ctx.main_data.join(TIMELINE_NAME));
    let hosts = network_hosts(&timeline.entries);
    let snap_root = ctx.main_data.join("snapshots");
    let (snapshots, snapshots_error) = match snapshot::history_data(&snap_root, &ctx.project) {
        Ok(h) => (h, None),
        Err(e) => (None, Some(e)),
    };
    let pending = ctx.server.as_ref().and_then(|s| s.pending());
    UiData {
        timeline,
        hosts,
        snapshots,
        snapshots_error,
        pending,
    }
}

fn load_timeline(path: &Path) -> TimelineView {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return TimelineView::default(),
        Err(e) => {
            return TimelineView {
                parse_error: Some(format!("cannot read timeline: {e}")),
                ..TimelineView::default()
            };
        }
    };
    match serde_json::from_slice::<RecordFile>(&bytes) {
        Ok(r) => TimelineView {
            exists: true,
            ok: r.ok,
            error: r.error,
            parse_error: None,
            entries: r.entries,
        },
        Err(e) => TimelineView {
            exists: true,
            parse_error: Some(format!("timeline file is not valid JSON: {e}")),
            ..TimelineView::default()
        },
    }
}

fn network_hosts(entries: &[RecordEntry]) -> Vec<HostSummary> {
    let mut map: BTreeMap<String, HostSummary> = BTreeMap::new();
    for e in entries.iter().filter(|e| e.action == "connect") {
        let host = e.result.trim();
        if host.is_empty() {
            continue;
        }
        let h = map.entry(host.to_string()).or_insert_with(|| HostSummary {
            host: host.to_string(),
            allow: 0,
            ask: 0,
            block: 0,
            last_decision: String::new(),
            last_rule: String::new(),
        });
        match e.decision.as_str() {
            "allow" => h.allow += 1,
            "ask" => h.ask += 1,
            "block" => h.block += 1,
            _ => {}
        }
        h.last_decision = e.decision.clone();
        h.last_rule = e.rule.clone();
    }
    map.into_values().collect()
}

fn decision_css(decision: &str) -> &'static str {
    if decision.starts_with("allow") {
        "badge ok"
    } else if decision.starts_with("block") {
        "badge bad"
    } else if decision.starts_with("ask") {
        "badge ask"
    } else {
        "badge neutral"
    }
}

fn clip_text(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(max).collect::<String>())
    }
}

fn valid_snapshot_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Run one window action through the CLI against the main data root.
/// Called on a worker thread (`off_thread`).
fn run_action(action: String) -> String {
    let Some(ctx) = ctx() else {
        return "guard window: no data folder configured".into();
    };
    if aio::paths::running(&ctx.main_data) {
        return "Another guard session is using this record; try again when it finishes.".into();
    }
    let (args, label): (Vec<String>, String) = if action == "undo" {
        (vec!["undo".into()], "undo".into())
    } else if action == "score" {
        (vec!["test".into(), "--box".into()], "score".into())
    } else if let Some(id) = action.strip_prefix("restore:") {
        if !valid_snapshot_id(id) {
            return "guard window: invalid snapshot id".into();
        }
        (vec!["restore".into(), id.into()], format!("restore {id}"))
    } else {
        return format!("guard window: unknown action `{action}`");
    };
    let out = std::process::Command::new(&ctx.exe)
        .args(&args)
        .current_dir(&ctx.project)
        .env("AIORT_DATA", &ctx.main_root)
        .stdin(Stdio::null())
        .output();
    match out {
        Ok(o) => {
            let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
            if !o.status.success() {
                let stderr = String::from_utf8_lossy(&o.stderr);
                let quiet: Vec<&str> = stderr
                    .lines()
                    .filter(|l| !l.starts_with("INFO  [aio]"))
                    .collect();
                if !quiet.is_empty() {
                    if !text.is_empty() && !text.ends_with('\n') {
                        text.push('\n');
                    }
                    text.push_str(&quiet.join("\n"));
                }
            }
            let text = text.trim_end().to_string();
            if text.is_empty() {
                if o.status.success() {
                    format!("guard {label}: done")
                } else {
                    format!("guard {label}: failed ({})", o.status)
                }
            } else {
                text
            }
        }
        Err(e) => format!("guard {label}: cannot run {}: {e}", ctx.exe.display()),
    }
}

// -------------------------------------------------------------- UI globals

static UI: Global<UiData> = Global::new(load_ui);
static ACTION_OUT: Global<String> = Global::new(String::new);
static BUSY: Global<String> = Global::new(String::new);
static LAST_ACTION: Global<String> = Global::new(String::new);
static NOTICE: Global<String> = Global::new(String::new);
static TRAY_ACTION: Global<String> = Global::new(String::new);

fn tray_undo() {
    TRAY_ACTION.set("undo".into());
}

fn tray_score() {
    TRAY_ACTION.set("score".into());
}

fn start_action(action: String) {
    if !BUSY.get_untracked().is_empty() {
        return;
    }
    BUSY.set(action.clone());
    LAST_ACTION.set(action.clone());
    NOTICE.set(String::new());
    spawn_forever(async move {
        let result = aio::effect::off_thread("guard-window-action", run_action, action).await;
        let text = match result {
            Ok(s) => s,
            Err(e) => format!("guard window: {}", e.why),
        };
        ACTION_OUT.set(text);
        BUSY.set(String::new());
        UI.set(load_ui());
    });
}

fn answer_pending(id: u64, reply: WindowReply, note: &str) {
    let ok = ctx()
        .and_then(|c| c.server.as_ref())
        .is_some_and(|s| s.answer(id, reply));
    if ok {
        NOTICE.set(note.into());
        UI.set(load_ui());
    } else {
        NOTICE.set("This question already ended or failed closed (never).".into());
        UI.set(load_ui());
    }
}

fn has_applied_snapshot() -> bool {
    UI.get()
        .snapshots
        .as_ref()
        .is_some_and(|h| h.steps.iter().any(|s| !s.undone))
}

fn is_busy() -> bool {
    !BUSY.get().is_empty()
}

fn project_label() -> String {
    ctx()
        .map(|c| c.project.display().to_string())
        .unwrap_or_default()
}

fn header_badge_css() -> &'static str {
    let t = UI.get().timeline;
    if !t.exists || t.parse_error.is_some() {
        "badge neutral"
    } else if t.ok {
        "badge ok"
    } else {
        "badge bad"
    }
}

fn header_badge_text() -> String {
    let t = UI.get().timeline;
    if let Some(err) = t.parse_error {
        format!("timeline error: {err}")
    } else if !t.exists {
        "timeline: waiting for first recorded run".into()
    } else if t.ok {
        format!("chain: OK ({} entries)", t.entries.len())
    } else {
        format!(
            "chain: BROKEN: {}",
            t.error.unwrap_or_else(|| "unknown".into())
        )
    }
}

fn busy_text() -> String {
    format!("Running {}…", BUSY.get())
}

// ------------------------------------------------------------------- views

const CSS: &str = r#"
:root { --bg:#f4f6f8; --card:#ffffff; --fg:#17202a; --muted:#5b6675; --border:#dce2ea;
  --code:#eef2f6; --ok:#137333; --ok-bg:#e6f4ea; --bad:#b3261e; --bad-bg:#fce8e6;
  --ask:#8a5a00; --ask-bg:#fff3d6; --neutral:#4b5563; --neutral-bg:#eef1f5; }
@media (prefers-color-scheme: dark) {
  :root { --bg:#11151b; --card:#181e27; --fg:#e6edf3; --muted:#9aa7b6; --border:#2a3342;
    --code:#0e1319; --ok:#7ee2a8; --ok-bg:#12351f; --bad:#ffb4ab; --bad-bg:#4a1c18;
    --ask:#ffd27a; --ask-bg:#4a3510; --neutral:#c3cdd9; --neutral-bg:#232c38; }
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body { background: var(--bg); color: var(--fg);
  font: 14px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; }
.wrap { max-width: 1040px; margin: 0 auto; padding: 16px 18px 36px;
  display: flex; flex-direction: column; gap: 12px; }
.top { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.top h1 { margin: 0; font-size: 24px; letter-spacing: -0.02em; }
.sub { margin: 2px 0 0; color: var(--muted); font-size: 13px; }
.top-right { display: flex; flex-direction: column; align-items: flex-end; gap: 4px; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 12px;
  padding: 12px 14px; box-shadow: 0 1px 2px rgba(0,0,0,.04); }
.card h2 { margin: 0 0 8px; font-size: 15px; }
.row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.spread { justify-content: space-between; }
.muted { color: var(--muted); }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
.badge { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 12px;
  font-weight: 600; white-space: nowrap; }
.badge.ok { color: var(--ok); background: var(--ok-bg); }
.badge.bad { color: var(--bad); background: var(--bad-bg); }
.badge.ask { color: var(--ask); background: var(--ask-bg); }
.badge.neutral { color: var(--neutral); background: var(--neutral-bg); }
.btn { font: inherit; padding: 5px 11px; border-radius: 8px; border: 1px solid var(--border);
  background: var(--card); color: var(--fg); cursor: pointer; }
.btn:hover:not(:disabled) { filter: brightness(0.97); }
.btn:disabled { opacity: 0.5; cursor: default; }
.btn.primary { background: #2563eb; border-color: #2563eb; color: #fff; }
.btn.danger { background: var(--bad-bg); border-color: var(--bad); color: var(--bad); }
.btn.ok { background: var(--ok-bg); border-color: var(--ok); color: var(--ok); }
.pending { border: 2px solid var(--ask); }
.pending .action { font-size: 15px; font-weight: 650; word-break: break-word; }
.pending .sentence { margin: 6px 0; }
.kv { display: grid; grid-template-columns: max-content 1fr; gap: 2px 12px; font-size: 13px; }
.kv dt { color: var(--muted); }
.kv dd { margin: 0; word-break: break-word; }
.tablewrap { max-height: 260px; overflow: auto; border: 1px solid var(--border); border-radius: 8px; }
table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
th { text-align: left; padding: 5px 7px; color: var(--muted); font-weight: 600;
  border-bottom: 1px solid var(--border); position: sticky; top: 0; background: var(--card); }
td { padding: 4px 7px; border-bottom: 1px solid var(--border); vertical-align: top; }
tr:last-child td { border-bottom: 0; }
.clip { max-width: 240px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.output { margin: 8px 0 0; padding: 10px; border-radius: 8px; background: var(--code);
  border: 1px solid var(--border); font: 12px/1.4 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  white-space: pre-wrap; word-break: break-word; max-height: 240px; overflow: auto; }
.notice { margin: 0; color: var(--ok); font-size: 13px; }
.tag { font-size: 12px; color: var(--muted); }
.empty { margin: 4px 0; }
"#;

#[component]
fn App() -> View {
    aio_shell::desktop::use_asks(|_| false);
    aio::kit::use_interval(Duration::from_millis(POLL_MS), true, || {
        let tray = TRAY_ACTION.get_untracked();
        if !tray.is_empty() {
            TRAY_ACTION.set(String::new());
            start_action(tray);
        }
        UI.set(load_ui());
    });
    rsx! {
        style { {CSS} }
        main { class: "wrap",
            Header {}
            PendingCard {}
            TimelineCard {}
            HostsCard {}
            SnapshotsCard {}
            ActionsCard {}
        }
    }
}

#[component]
fn Header() -> View {
    rsx! {
        header { class: "top",
            div {
                h1 { "guard" }
                p { class: "sub", "local AI-agent safety · waiting questions, record, snapshots, network" }
            }
            div { class: "top-right",
                span { class: header_badge_css(), "data-t": "chain-badge", {header_badge_text()} }
                span { class: "tag mono", "data-t": "project", {project_label()} }
            }
        }
    }
}

#[component]
fn PendingCard() -> View {
    rsx! {
        if let Some(p) = UI.get().pending {
            section { class: "card pending", "data-t": "pending",
                if p.request.confirm {
                    h2 { "Confirm always-allow rule" }
                    p { class: "action", "data-t": "question-action", {p.request.question.action.clone()} }
                    p { class: "sentence", "You allowed this three or more times. Save an always-for-this-project rule?" }
                    div { class: "row",
                        button { class: "btn primary", "data-t": "confirm-yes",
                            onclick: move |_| answer_pending(p.id, WindowReply { answer: None, confirm: Some(true) }, "Rule confirmed (always for this project)."),
                            "Always allow for this project"
                        }
                        button { class: "btn danger", "data-t": "confirm-no",
                            onclick: move |_| answer_pending(p.id, WindowReply { answer: None, confirm: Some(false) }, "Rule not saved."),
                            "No, ask me each time"
                        }
                    }
                } else {
                    h2 { class: "row",
                        span { "Waiting question" }
                        span { class: "badge ask", "data-t": "question-risk", {format!("{} risk", p.request.question.risk)} }
                        span { class: "tag", {format!("{} · {}", p.request.question.kind, if p.request.question.taint { "tainted session" } else { "normal" })} }
                    }
                    p { class: "action", "data-t": "question-action", {p.request.question.action.clone()} }
                    p { class: "sentence", "data-t": "question-sentence", {p.request.question.sentence.clone()} }
                    dl { class: "kv",
                        dt { "where" } dd { "data-t": "question-location", {p.request.question.location.clone()} }
                        dt { "how much" } dd { "data-t": "question-amount", {p.request.question.amount.clone()} }
                    }
                    if p.request.repeats >= RULE_AFTER {
                        p { class: "tag", "data-t": "question-repeats",
                            {format!("You said yes {} times. Choosing Always for this project saves a rule after you confirm it.", p.request.repeats)}
                        }
                    }
                    div { class: "row", style: "margin-top:10px",
                        button { class: "btn primary", "data-t": "allow-once",
                            onclick: move |_| answer_pending(p.id, WindowReply { answer: Some(Answer::Once), confirm: None }, "Allowed once."),
                            "Allow once"
                        }
                        if !p.request.question.taint {
                            button { class: "btn ok", "data-t": "allow-always",
                                onclick: move |_| answer_pending(p.id, WindowReply { answer: Some(Answer::Always), confirm: None }, "Always allowed for this project."),
                                "Always for this project"
                            }
                        }
                        button { class: "btn danger", "data-t": "deny",
                            onclick: move |_| answer_pending(p.id, WindowReply { answer: Some(Answer::Never), confirm: None }, "Denied (never)."),
                            "Never"
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn TimelineCard() -> View {
    rsx! {
        section { class: "card",
            h2 { "Record timeline" }
            if let Some(err) = UI.get().timeline.parse_error {
                p { class: "muted", "data-t": "timeline-error", {err} }
            } else if !UI.get().timeline.exists {
                p { class: "muted empty", "data-t": "timeline-empty",
                    "No record yet. Run guard run -- <agent> or guard agent …; each decision appears here live."
                }
            } else {
                div { class: "tablewrap",
                    table { "data-t": "timeline",
                        thead { tr {
                            th { "seq" } th { "time (UTC)" } th { "action" }
                            th { "decision" } th { "rule" } th { "snapshot" } th { "result" }
                        } }
                        tbody {
                            for e in UI.get().timeline.entries.clone().into_iter().rev() {
                                tr { key: "{e.seq}", "data-t": "entry",
                                    td { {e.seq} }
                                    td { class: "mono", {snapshot::format_time_utc(e.at)} }
                                    td { {e.action.clone()} }
                                    td { span { class: decision_css(&e.decision), {e.decision.clone()} } }
                                    td { class: "mono clip", title: "{e.rule}", {clip_text(&e.rule, 28)} }
                                    td { class: "mono clip", title: "{e.snapshot}", {clip_text(&e.snapshot, 20)} }
                                    td { class: "clip", title: "{e.result}", {clip_text(&e.result, 80)} }
                                }
                            }
                            if UI.get().timeline.entries.is_empty() {
                                tr { td { colspan: "7", class: "muted", "No entries recorded yet." } }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn HostsCard() -> View {
    rsx! {
        section { class: "card",
            h2 { "Network map" }
            if UI.get().hosts.is_empty() {
                p { class: "muted empty", "data-t": "hosts-empty", "No network decisions recorded yet." }
            } else {
                div { class: "tablewrap", style: "max-height:180px",
                    table { "data-t": "hosts",
                        thead { tr {
                            th { "host" } th { "allowed" } th { "asked" } th { "blocked" }
                            th { "last decision" } th { "last rule" }
                        } }
                        tbody {
                            for h in UI.get().hosts.clone() {
                                tr { key: "{h.host}", "data-t": "host",
                                    td { class: "mono", {h.host.clone()} }
                                    td { {h.allow} }
                                    td { {h.ask} }
                                    td { {h.block} }
                                    td { span { class: decision_css(&h.last_decision), {h.last_decision.clone()} } }
                                    td { class: "mono clip", title: "{h.last_rule}", {clip_text(&h.last_rule, 40)} }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn SnapshotsCard() -> View {
    rsx! {
        section { class: "card",
            h2 { "Snapshots (this project)" }
            if let Some(err) = UI.get().snapshots_error {
                p { class: "muted", "data-t": "snapshots-error", {err} }
            } else if UI.get().snapshots.is_none() {
                p { class: "muted empty", "data-t": "snapshots-empty", "No snapshots yet for this project." }
            } else if let Some(h) = UI.get().snapshots {
                div { class: "tablewrap", style: "max-height:200px",
                    table { "data-t": "snapshots",
                        thead { tr {
                            th { "seq" } th { "time (UTC)" } th { "state" } th { "id" }
                            th { "changes" } th { "" }
                        } }
                        tbody {
                            for s in h.steps.iter().rev().cloned().collect::<Vec<_>>() {
                                tr { key: "{s.id}", "data-t": "snapshot",
                                    td { {s.seq} }
                                    td { class: "mono", {snapshot::format_time_utc(s.at)} }
                                    td {
                                        if s.undone {
                                            span { class: "badge neutral", "undone" }
                                        } else {
                                            span { class: "badge ok", "applied" }
                                        }
                                    }
                                    td { class: "mono clip", title: "{s.id}", {clip_text(&s.id, 26)} }
                                    td { class: "clip", title: "{s.changes.join(\", \")}", {clip_text(&s.changes.join(", "), 60)} }
                                    td {
                                        button { class: "btn", "data-t": "restore-{s.id}", disabled: is_busy(),
                                            onclick: move |_| start_action(format!("restore:{}", s.id)),
                                            "Restore before"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if !h.ops.is_empty() {
                    p { class: "tag", style: "margin:8px 0 2px", "Recent undo/restore actions" }
                    div { class: "tablewrap", style: "max-height:90px",
                        table { "data-t": "snapshot-ops",
                            tbody {
                                for (i, op) in h.ops.iter().rev().take(8).cloned().enumerate() {
                                    tr { key: "op-{i}",
                                        td { class: "mono", {snapshot::format_time_utc(op.at)} }
                                        td { {op.kind.clone()} }
                                        td { class: "mono clip", {clip_text(&op.step_id, 26)} }
                                        td { class: "clip", {clip_text(&op.result, 70)} }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn ActionsCard() -> View {
    rsx! {
        section { class: "card",
            div { class: "row spread",
                div { class: "row",
                    button { class: "btn primary", "data-t": "undo",
                        disabled: !has_applied_snapshot() || is_busy(),
                        onclick: move |_| start_action("undo".into()),
                        "Undo last change"
                    }
                    button { class: "btn", "data-t": "score",
                        disabled: is_busy(),
                        onclick: move |_| start_action("score".into()),
                        "Run score"
                    }
                }
                if is_busy() {
                    span { class: "muted", "data-t": "busy", {busy_text()} }
                }
            }
            if !NOTICE.get().is_empty() {
                p { class: "notice", "data-t": "notice", {NOTICE.get()} }
            }
            if !ACTION_OUT.get().is_empty() {
                p { class: "tag", style: "margin:8px 0 0", "Last action: {LAST_ACTION.get()}" }
                pre { class: "output", "data-t": "action-output", {ACTION_OUT.get()} }
            }
            p { class: "tag", style: "margin:8px 0 0",
                "Undo and restore act on the project folder shown above; Run score executes guard test --box."
            }
        }
    }
}

// ------------------------------------------------------------- entry point

const TRAY_MENU: &[aio_shell::desktop::Item] = &[
    aio_shell::desktop::Item::run("Undo last change", tray_undo),
    aio_shell::desktop::Item::run("Run score", tray_score),
    aio_shell::desktop::Item::SEPARATOR,
];

/// Open the guard window and tray until it closes. The approval socket is
/// served while the window runs; closing it removes the socket.
pub fn run(
    cfg: &aio::config::Config,
    dirs: &aio::paths::AppDirs,
    main_data: PathBuf,
    main_root: PathBuf,
    project: PathBuf,
) -> io::Result<()> {
    let _ = fs::create_dir_all(&main_data);
    let socket = main_data.join(SOCKET_NAME);
    let server = match ApprovalServer::start(&socket) {
        Ok(s) => Some(Arc::new(s)),
        Err(e) => {
            eprintln!(
                "guard window: window approvals unavailable ({e}); questions fall back to desktop dialog / never"
            );
            None
        }
    };
    let exe = std::env::current_exe()?;
    let context = Context {
        main_data,
        main_root,
        project,
        exe,
        server,
    };
    let server_cleanup = context.server.clone();
    if !install_context(context) {
        eprintln!("guard window: context already installed");
    }
    let win = aio_shell::Window {
        title: "guard",
        width: 1040,
        height: 760,
        min_width: 720,
        min_height: 520,
        tray: Some(aio_shell::desktop::Tray {
            tooltip: Some("guard — local AI-agent safety"),
            close_to_tray: true,
            menu: TRAY_MENU,
        }),
        ..aio_shell::Window::of(cfg)
    };
    let res = aio_shell::run(App, win, dirs);
    if let Some(server) = server_cleanup {
        server.close();
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use guard_core::approval::{Approver, Question, WindowApprover};
    use guard_core::record::next_entry;

    fn entry(action: &str, decision: &str, rule: &str, result: &str) -> RecordEntry {
        next_entry(&[], 1, action, decision, rule, result, "")
    }

    fn question() -> Question {
        Question {
            kind: "command".into(),
            key: "command:docker run x".into(),
            risk: "high".into(),
            action: "docker run x".into(),
            location: "project".into(),
            amount: "1 command".into(),
            sentence: "Runs a container.".into(),
            taint: false,
        }
    }

    #[test]
    fn timeline_json_round_trips_and_bad_files_are_reported() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(TIMELINE_NAME);
        assert_eq!(load_timeline(&path), TimelineView::default());
        let entries = vec![entry("start", "allow", "guard:run", "agent=sh")];
        write_timeline(&path, &entries);
        let t = load_timeline(&path);
        assert!(t.exists && t.ok && t.parse_error.is_none());
        assert_eq!(t.entries, entries);
        fs::write(&path, b"not json").unwrap();
        let t = load_timeline(&path);
        assert!(t.parse_error.as_deref().unwrap().contains("not valid JSON"));
        let broken = RecordFile {
            ok: false,
            error: Some("entry 2: hash mismatch".into()),
            entries: Vec::new(),
        };
        fs::write(&path, serde_json::to_vec(&broken).unwrap()).unwrap();
        let t = load_timeline(&path);
        assert!(t.exists && !t.ok);
        assert_eq!(t.error.as_deref(), Some("entry 2: hash mismatch"));
    }

    #[test]
    fn network_map_groups_connect_entries() {
        let mut entries = Vec::new();
        let e1 = next_entry(
            &entries,
            1,
            "connect",
            "allow",
            "allow:a.test",
            "a.test",
            "",
        );
        entries.push(e1);
        let e2 = next_entry(
            &entries,
            2,
            "connect",
            "block",
            "default:block",
            "b.test",
            "",
        );
        entries.push(e2);
        let e3 = next_entry(
            &entries,
            3,
            "connect",
            "block",
            "default:block",
            "a.test",
            "",
        );
        entries.push(e3);
        let e4 = next_entry(&entries, 4, "decide", "allow", "r", "not a host", "");
        entries.push(e4);
        let hosts = network_hosts(&entries);
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].host, "a.test");
        assert_eq!((hosts[0].allow, hosts[0].block), (1, 1));
        assert_eq!(hosts[0].last_decision, "block");
        assert_eq!(hosts[1].host, "b.test");
        assert_eq!(hosts[1].block, 1);
    }

    #[test]
    fn helpers_and_snapshot_id_validation() {
        assert_eq!(decision_css("allow"), "badge ok");
        assert_eq!(decision_css("block"), "badge bad");
        assert_eq!(decision_css("ask"), "badge ask");
        assert_eq!(decision_css("exit=0"), "badge neutral");
        assert_eq!(clip_text("abcdef", 4), "abcd…");
        assert_eq!(clip_text("abc", 4), "abc");
        assert!(valid_snapshot_id("20261216T131500123Z-1"));
        assert!(!valid_snapshot_id(""));
        assert!(!valid_snapshot_id("../x"));
        assert!(!valid_snapshot_id(&"a".repeat(65)));
    }

    #[test]
    fn approval_server_and_window_client_round_trip_fail_closed() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join(SOCKET_NAME);
        let server =
            Arc::new(ApprovalServer::start_with_timeout(&sock, Duration::from_secs(5)).unwrap());
        let client_sock = sock.clone();
        let q = question();

        // Ask path: pending appears, a matching answer returns once; stale id does nothing.
        let c1 = std::thread::spawn({
            let sock = client_sock.clone();
            let q = q.clone();
            move || WindowApprover::with_timeout(&sock, Duration::from_secs(3)).answer(&q, 1)
        });
        let p = wait_pending(&server).expect("pending question");
        assert_eq!(p.request.question, q);
        assert!(!p.request.confirm);
        assert!(!server.answer(
            p.id + 99,
            WindowReply {
                answer: Some(Answer::Once),
                confirm: None
            }
        ));
        assert!(server.answer(
            p.id,
            WindowReply {
                answer: Some(Answer::Once),
                confirm: None
            }
        ));
        assert_eq!(c1.join().unwrap(), Answer::Once);
        assert_eq!(server.pending(), None);

        // Confirm path.
        let c2 = std::thread::spawn({
            let sock = client_sock.clone();
            let q = q.clone();
            move || WindowApprover::with_timeout(&sock, Duration::from_secs(3)).confirm_rule(&q)
        });
        let p = wait_pending(&server).expect("pending confirm");
        assert!(p.request.confirm);
        assert!(server.answer(
            p.id,
            WindowReply {
                answer: None,
                confirm: Some(true)
            }
        ));
        assert!(c2.join().unwrap());

        // Second concurrent question while one waits fails closed.
        let c3 = std::thread::spawn({
            let sock = client_sock.clone();
            let q = q.clone();
            move || WindowApprover::with_timeout(&sock, Duration::from_secs(3)).answer(&q, 1)
        });
        let p = wait_pending(&server).expect("pending first");
        assert_eq!(
            WindowApprover::with_timeout(&client_sock, Duration::from_secs(1)).answer(&q, 1),
            Answer::Never
        );
        assert!(server.answer(
            p.id,
            WindowReply {
                answer: Some(Answer::Never),
                confirm: None
            }
        ));
        assert_eq!(c3.join().unwrap(), Answer::Never);

        // Stop while a question waits: client gets never; socket disappears.
        let c4 = std::thread::spawn({
            let sock = client_sock.clone();
            let q = q.clone();
            move || WindowApprover::with_timeout(&sock, Duration::from_secs(3)).answer(&q, 1)
        });
        let _p = wait_pending(&server).expect("pending before stop");
        drop(server);
        assert_eq!(c4.join().unwrap(), Answer::Never);
        assert!(!sock.exists());
    }

    fn wait_pending(server: &ApprovalServer) -> Option<PendingView> {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Some(p) = server.pending() {
                return Some(p);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        None
    }
}
