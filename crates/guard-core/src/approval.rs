//! Approval questions: once / always for this project / never, with a
//! ten-minute timeout and project-scoped rules stored outside the project.
//!
//! The proxy asks directly; the in-box relay asks over a Unix socket mounted
//! read-only at `/run/guard/approve.sock`. Every answer is recorded. A rule is
//! only saved after an explicit "always" (or after the user confirms the offer
//! that follows three similar yes answers). Questions marked `taint` never
//! bypass the next ask through an "always" rule.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const ASK_TIMEOUT: Duration = Duration::from_secs(600);
pub const RULE_AFTER: u32 = 3;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Question {
    /// "command", "network" or "taint".
    pub kind: String,
    /// Exact action signature used for project approval rules.
    pub key: String,
    /// "high", "medium" or "low".
    pub risk: String,
    /// The real action, not the agent's description of it.
    pub action: String,
    pub location: String,
    pub amount: String,
    pub sentence: String,
    /// Tainted-session questions always need a person; "always" does not
    /// create a reusable rule for them.
    #[serde(default)]
    pub taint: bool,
}

impl Question {
    pub fn prompt(&self) -> String {
        format!(
            "guard asks [{} risk]\n  action: {}\n  where: {}\n  how much: {}\n  {}\n  answer: [o]nce / [a]lways for this project / [n]ever",
            self.risk, self.action, self.location, self.amount, self.sentence
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Answer {
    Once,
    Always,
    Never,
}

impl Answer {
    pub fn as_str(self) -> &'static str {
        match self {
            Answer::Once => "once",
            Answer::Always => "always",
            Answer::Never => "never",
        }
    }
}

pub trait Approver: Send + Sync {
    fn answer(&self, q: &Question, repeats: u32) -> Answer;
    fn confirm_rule(&self, _q: &Question) -> bool {
        false
    }
}

/// Always says no. The default when there is no way to ask (fail closed).
pub struct DenyApprover;

impl Approver for DenyApprover {
    fn answer(&self, _q: &Question, _repeats: u32) -> Answer {
        Answer::Never
    }
}

/// Deterministic approver for tests: answers in order, then `default`.
pub struct ScriptedApprover {
    answers: Mutex<VecDeque<Answer>>,
    default: Answer,
    confirm: bool,
    pub questions: Mutex<Vec<Question>>,
}

impl ScriptedApprover {
    pub fn new(answers: Vec<Answer>, default: Answer) -> Self {
        Self {
            answers: Mutex::new(answers.into()),
            default,
            confirm: false,
            questions: Mutex::new(Vec::new()),
        }
    }

    pub fn with_confirm(mut self, confirm: bool) -> Self {
        self.confirm = confirm;
        self
    }

    pub fn asked(&self) -> Vec<Question> {
        self.questions.lock().map(|v| v.clone()).unwrap_or_default()
    }
}

impl Approver for ScriptedApprover {
    fn answer(&self, q: &Question, _repeats: u32) -> Answer {
        if let Ok(mut v) = self.questions.lock() {
            v.push(q.clone());
        }
        self.answers
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front())
            .unwrap_or(self.default)
    }

    fn confirm_rule(&self, _q: &Question) -> bool {
        self.confirm
    }
}

/// Ask in the terminal (through `/dev/tty`, so stdin/stdout of the boxed
/// agent are untouched). No terminal, EOF, timeout or unknown input = never.
pub struct TerminalApprover;

impl TerminalApprover {
    fn ask_line(prompt: &str) -> Option<String> {
        let mut tty = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .ok()?;
        tty.write_all(prompt.as_bytes()).ok()?;
        tty.write_all(b" ").ok()?;
        tty.flush().ok()?;
        let fd = std::os::unix::io::AsRawFd::as_raw_fd(&tty);
        read_line_timeout(fd, ASK_TIMEOUT).map(|line| line.trim().to_ascii_lowercase())
    }
}

impl Approver for TerminalApprover {
    fn answer(&self, q: &Question, repeats: u32) -> Answer {
        let mut prompt = q.prompt();
        if repeats >= RULE_AFTER {
            prompt.push_str(&format!(
                "\n  (you said yes {} times; answer 'a' to confirm an always-for-this-project rule)",
                repeats
            ));
        }
        let Some(line) = Self::ask_line(&prompt) else {
            return Answer::Never;
        };
        match line.as_str() {
            "" | "n" | "no" | "never" => Answer::Never,
            "o" | "once" | "y" | "yes" => Answer::Once,
            "a" | "always" => Answer::Always,
            _ => Answer::Never,
        }
    }

    fn confirm_rule(&self, q: &Question) -> bool {
        let prompt = format!(
            "guard: you allowed this 3 times. Always allow `{}` for this project? [y/N]",
            q.action
        );
        matches!(
            Self::ask_line(&prompt).as_deref(),
            Some("y" | "yes" | "a" | "always")
        )
    }
}

/// Ask in a desktop dialog (`zenity`) when there is no terminal. Timeout,
/// close, cancel, missing zenity or any unexpected output means **never**.
pub struct DesktopApprover {
    bin: PathBuf,
    timeout: Duration,
}

impl Default for DesktopApprover {
    fn default() -> Self {
        Self {
            bin: PathBuf::from("zenity"),
            timeout: ASK_TIMEOUT,
        }
    }
}

impl DesktopApprover {
    pub fn new() -> Self {
        Self::default()
    }

    fn run(&self, args: &[String]) -> Option<(i32, String)> {
        // A script just written by another thread can briefly be ETXTBSY.
        let mut tries = 0;
        let mut child: Child = loop {
            match Command::new(&self.bin)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(c) => break c,
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && tries < 20 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return None,
            }
        };
        let deadline = Instant::now() + self.timeout + Duration::from_secs(30);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        }?;
        let mut out = String::new();
        if let Some(mut stdout) = child.stdout.take() {
            let _ = stdout.read_to_string(&mut out);
        }
        Some((status.code().unwrap_or(-1), out))
    }

    fn question_args(&self, q: &Question, repeats: u32) -> Vec<String> {
        let mut text = q.prompt();
        if repeats >= RULE_AFTER {
            text.push_str(&format!(
                "\n(you said yes {} times; choose 'Always for this project' to confirm a rule)",
                repeats
            ));
        }
        let secs = self.timeout.as_secs().clamp(1, 86400).to_string();
        vec![
            "--list".into(),
            "--radiolist".into(),
            "--title=guard approval".into(),
            format!("--text={text}"),
            "--column=Pick".into(),
            "--column=Answer".into(),
            "--hide-header".into(),
            "--print-column=2".into(),
            "--separator=,".into(),
            "--no-markup".into(),
            format!("--timeout={secs}"),
            "FALSE".into(),
            "Allow once".into(),
            "FALSE".into(),
            "Always for this project".into(),
            "TRUE".into(),
            "Never".into(),
        ]
    }
}

fn answer_from_desktop(status: i32, stdout: &str) -> Answer {
    if status != 0 {
        return Answer::Never;
    }
    match stdout.trim() {
        "Allow once" => Answer::Once,
        "Always for this project" => Answer::Always,
        _ => Answer::Never,
    }
}

impl Approver for DesktopApprover {
    fn answer(&self, q: &Question, repeats: u32) -> Answer {
        let args = self.question_args(q, repeats);
        match self.run(&args) {
            Some((status, out)) => answer_from_desktop(status, &out),
            None => Answer::Never,
        }
    }

    fn confirm_rule(&self, q: &Question) -> bool {
        let secs = self.timeout.as_secs().clamp(1, 86400).to_string();
        let text = format!(
            "guard: you allowed this 3 times. Always allow `{}` for this project?",
            q.action
        );
        let args = vec![
            "--question".into(),
            "--title=guard approval".into(),
            format!("--text={text}"),
            "--ok-label=Always allow".into(),
            "--cancel-label=No".into(),
            "--default-cancel".into(),
            "--no-markup".into(),
            format!("--timeout={secs}"),
        ];
        matches!(self.run(&args), Some((0, _)))
    }
}

/// Ask in a macOS dialog (`osascript`) when there is no terminal or window.
/// Timeout, cancel, missing osascript or unexpected output means **never**.
pub struct MacDesktopApprover {
    bin: PathBuf,
    timeout: Duration,
}

impl Default for MacDesktopApprover {
    fn default() -> Self {
        Self {
            bin: PathBuf::from("osascript"),
            timeout: ASK_TIMEOUT,
        }
    }
}

impl MacDesktopApprover {
    pub fn new() -> Self {
        Self::default()
    }

    fn run(&self, script: &str) -> Option<(i32, String)> {
        let mut tries = 0;
        let mut child: Child = loop {
            match Command::new(&self.bin)
                .arg("-e")
                .arg(script)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(c) => break c,
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && tries < 20 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return None,
            }
        };
        let deadline = Instant::now() + self.timeout + Duration::from_secs(30);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        }?;
        let mut out = String::new();
        if let Some(mut stdout) = child.stdout.take() {
            let _ = stdout.read_to_string(&mut out);
        }
        Some((status.code().unwrap_or(-1), out))
    }

    fn question_script(&self, q: &Question, repeats: u32) -> String {
        let mut text = q.prompt();
        if repeats >= RULE_AFTER {
            text.push_str(&format!(
                "\n(you said yes {} times; choose 'Always for this project' to confirm a rule)",
                repeats
            ));
        }
        let secs = self.timeout.as_secs().clamp(1, 86400);
        format!(
            "set r to display dialog {} with title \"guard approval\" buttons {{\"Allow once\", \"Always for this project\", \"Never\"}} default button \"Never\" cancel button \"Never\" giving up after {secs}\nreturn \"btn:\" & (button returned of r) & \" gave:\" & (gave up of r)",
            apple_script_text(&text)
        )
    }

    fn confirm_script(&self, q: &Question) -> String {
        let secs = self.timeout.as_secs().clamp(1, 86400);
        let text = format!(
            "guard: you allowed this 3 times. Always allow `{}` for this project?",
            q.action
        );
        format!(
            "set r to display dialog {} with title \"guard approval\" buttons {{\"Always allow\", \"No\"}} default button \"No\" cancel button \"No\" giving up after {secs}\nreturn \"btn:\" & (button returned of r) & \" gave:\" & (gave up of r)",
            apple_script_text(&text)
        )
    }
}

/// Build an AppleScript string expression from plain text (line breaks become
/// `return` joins; quotes and backslashes are escaped).
fn apple_script_text(text: &str) -> String {
    let mut parts = Vec::new();
    for line in text.split('\n') {
        let mut s = String::from("\"");
        for c in line.chars() {
            match c {
                '\\' => s.push_str("\\\\"),
                '"' => s.push_str("\\\""),
                other => s.push(other),
            }
        }
        s.push('"');
        parts.push(s);
    }
    if parts.is_empty() {
        return "\"\"".into();
    }
    parts.join(" & return & ")
}

fn answer_from_osascript(status: i32, stdout: &str) -> Answer {
    if status != 0 {
        return Answer::Never;
    }
    let out = stdout.trim();
    if !out.contains("gave:false") {
        return Answer::Never;
    }
    if out.contains("btn:Allow once") {
        Answer::Once
    } else if out.contains("btn:Always for this project") {
        Answer::Always
    } else {
        Answer::Never
    }
}

impl Approver for MacDesktopApprover {
    fn answer(&self, q: &Question, repeats: u32) -> Answer {
        match self.run(&self.question_script(q, repeats)) {
            Some((status, out)) => answer_from_osascript(status, &out),
            None => Answer::Never,
        }
    }

    fn confirm_rule(&self, q: &Question) -> bool {
        match self.run(&self.confirm_script(q)) {
            Some((0, out)) => out.contains("gave:false") && out.contains("btn:Always allow"),
            _ => false,
        }
    }
}

/// One request sent to a running guard window over its local approval
/// socket. `confirm` asks the three-yes rule confirmation; otherwise the
/// window shows the question with once / always / never.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowRequest {
    pub question: Question,
    #[serde(default)]
    pub confirm: bool,
    #[serde(default)]
    pub repeats: u32,
}

/// The window's answer. `answer` belongs to a question request, `confirm`
/// to a rule confirmation; a reply with the wrong field fails closed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowReply {
    #[serde(default)]
    pub answer: Option<Answer>,
    #[serde(default)]
    pub confirm: Option<bool>,
}

impl WindowReply {
    pub fn fail_closed(req: &WindowRequest) -> Self {
        if req.confirm {
            Self {
                answer: None,
                confirm: Some(false),
            }
        } else {
            Self {
                answer: Some(Answer::Never),
                confirm: None,
            }
        }
    }
}

/// Ask in a running guard window through its Unix socket. Timeout, missing
/// window, bad reply or any error means **never** (fail closed).
pub struct WindowApprover {
    socket: PathBuf,
    read_timeout: Duration,
}

impl WindowApprover {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            read_timeout: ASK_TIMEOUT + Duration::from_secs(30),
        }
    }

    pub fn with_timeout(socket: impl Into<PathBuf>, read_timeout: Duration) -> Self {
        Self {
            socket: socket.into(),
            read_timeout,
        }
    }

    /// Whether a window's approver is listening on `socket`: it is a Unix
    /// socket and a connection succeeds (a stale socket file does not count).
    pub fn available(socket: &Path) -> bool {
        let is_socket = fs::metadata(socket)
            .map(|m| m.file_type().is_socket())
            .unwrap_or(false);
        if !is_socket {
            return false;
        }
        match UnixStream::connect(socket) {
            Ok(stream) => {
                let _ = stream.shutdown(Shutdown::Both);
                true
            }
            Err(_) => false,
        }
    }

    fn exchange(&self, req: &WindowRequest) -> Option<WindowReply> {
        let mut stream = UnixStream::connect(&self.socket).ok()?;
        let _ = stream.set_read_timeout(Some(self.read_timeout));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let line = serde_json::to_string(req).ok()?;
        if stream.write_all(line.as_bytes()).is_err()
            || stream.write_all(b"\n").is_err()
            || stream.flush().is_err()
        {
            return None;
        }
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.contains(&b'\n') || buf.len() > 64 * 1024 {
                        break;
                    }
                }
                Err(_) => return None,
            }
        }
        let line: Vec<u8> = buf.into_iter().take_while(|b| *b != b'\n').collect();
        serde_json::from_slice::<WindowReply>(&line).ok()
    }
}

impl Approver for WindowApprover {
    fn answer(&self, q: &Question, repeats: u32) -> Answer {
        let req = WindowRequest {
            question: q.clone(),
            confirm: false,
            repeats,
        };
        match self.exchange(&req) {
            Some(r) if r.confirm.is_none() => r.answer.unwrap_or(Answer::Never),
            _ => Answer::Never,
        }
    }

    fn confirm_rule(&self, q: &Question) -> bool {
        let req = WindowRequest {
            question: q.clone(),
            confirm: true,
            repeats: 0,
        };
        match self.exchange(&req) {
            Some(r) if r.answer.is_none() => r.confirm.unwrap_or(false),
            _ => false,
        }
    }
}

/// Terminal when `/dev/tty` is present, else a running guard window, else a
/// desktop dialog. Still fail closed: no terminal, window, desktop or
/// answer means **never**.
#[derive(Default)]
pub struct AutoApprover {
    window_socket: Option<PathBuf>,
}

impl AutoApprover {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_window_socket(socket: impl Into<PathBuf>) -> Self {
        Self {
            window_socket: Some(socket.into()),
        }
    }

    fn has_terminal() -> bool {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .is_ok()
    }

    fn window_socket(&self) -> Option<&Path> {
        self.window_socket
            .as_deref()
            .filter(|p| WindowApprover::available(p))
    }
}

impl Approver for AutoApprover {
    fn answer(&self, q: &Question, repeats: u32) -> Answer {
        if Self::has_terminal() {
            TerminalApprover.answer(q, repeats)
        } else if let Some(socket) = self.window_socket() {
            WindowApprover::new(socket).answer(q, repeats)
        } else {
            desktop_answer(q, repeats)
        }
    }

    fn confirm_rule(&self, q: &Question) -> bool {
        if Self::has_terminal() {
            TerminalApprover.confirm_rule(q)
        } else if let Some(socket) = self.window_socket() {
            WindowApprover::new(socket).confirm_rule(q)
        } else {
            desktop_confirm(q)
        }
    }
}

/// Desktop dialog fallback for the current platform.
#[cfg(target_os = "macos")]
fn desktop_answer(q: &Question, repeats: u32) -> Answer {
    MacDesktopApprover::new().answer(q, repeats)
}
#[cfg(not(target_os = "macos"))]
fn desktop_answer(q: &Question, repeats: u32) -> Answer {
    DesktopApprover::new().answer(q, repeats)
}
#[cfg(target_os = "macos")]
fn desktop_confirm(q: &Question) -> bool {
    MacDesktopApprover::new().confirm_rule(q)
}
#[cfg(not(target_os = "macos"))]
fn desktop_confirm(q: &Question) -> bool {
    DesktopApprover::new().confirm_rule(q)
}

fn read_line_timeout(fd: i32, timeout: Duration) -> Option<String> {
    let start = std::time::Instant::now();
    let mut line = Vec::new();
    loop {
        let elapsed = start.elapsed();
        if elapsed >= timeout {
            return None;
        }
        let left = (timeout - elapsed).as_millis().min(i32::MAX as u128) as i32;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let r = unsafe { libc::poll(&mut pfd, 1, left) };
        if r < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if r == 0 {
            return None;
        }
        let mut b = [0u8; 1];
        let n = unsafe { libc::read(fd, b.as_mut_ptr() as *mut libc::c_void, 1) };
        if n <= 0 {
            return if line.is_empty() {
                None
            } else {
                Some(String::from_utf8_lossy(&line).into_owned())
            };
        }
        if b[0] == b'\n' || b[0] == b'\r' {
            return Some(String::from_utf8_lossy(&line).into_owned());
        }
        if line.len() > 256 {
            return None;
        }
        line.push(b[0]);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalEvent {
    pub at: i64,
    pub kind: String,
    pub key: String,
    pub action: String,
    pub risk: String,
    pub answer: String,
    pub detail: String,
    pub taint: bool,
}

impl ApprovalEvent {
    pub fn allowed(&self) -> bool {
        self.answer != "never"
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum RuleDecision {
    Allow,
    Deny,
}

#[derive(Serialize, Deserialize, Default)]
struct StoreFile {
    #[serde(default)]
    project: String,
    #[serde(default)]
    rules: BTreeMap<String, RuleDecision>,
}

pub struct ApprovalService {
    project: PathBuf,
    store_path: Option<PathBuf>,
    rules: Mutex<BTreeMap<String, RuleDecision>>,
    approver: Arc<dyn Approver>,
    prompt_lock: Mutex<()>,
    counts: Mutex<HashMap<String, u32>>,
    offered: Mutex<HashSet<String>>,
    events: Mutex<Vec<ApprovalEvent>>,
}

impl ApprovalService {
    pub fn new(
        project: &Path,
        approvals_root: Option<&Path>,
        approver: Arc<dyn Approver>,
    ) -> Result<Self, String> {
        let project = fs::canonicalize(project).unwrap_or_else(|_| project.to_path_buf());
        let key = project_key(&project);
        let (store_path, rules) = if let Some(root) = approvals_root {
            fs::create_dir_all(root)
                .map_err(|e| format!("cannot create approvals folder {}: {e}", root.display()))?;
            let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o700));
            let path = root.join(format!("{key}.json"));
            let rules = match fs::read(&path) {
                Ok(bytes) => {
                    let file: StoreFile = serde_json::from_slice(&bytes)
                        .map_err(|_| "approval rules are damaged (fail closed)".to_string())?;
                    if !file.project.is_empty() && Path::new(&file.project) != project {
                        return Err("approval rules belong to another project".into());
                    }
                    file.rules
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
                Err(e) => return Err(format!("cannot read approval rules: {e}")),
            };
            (Some(path), rules)
        } else {
            (None, BTreeMap::new())
        };
        Ok(Self {
            project,
            store_path,
            rules: Mutex::new(rules),
            approver,
            prompt_lock: Mutex::new(()),
            counts: Mutex::new(HashMap::new()),
            offered: Mutex::new(HashSet::new()),
            events: Mutex::new(Vec::new()),
        })
    }

    pub fn project(&self) -> &Path {
        &self.project
    }

    fn save(&self, rules: &BTreeMap<String, RuleDecision>) -> Result<(), String> {
        let Some(path) = &self.store_path else {
            return Ok(());
        };
        let parent = path
            .parent()
            .ok_or_else(|| "approval store path has no folder".to_string())?;
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        let file = StoreFile {
            project: self.project.to_string_lossy().into_owned(),
            rules: rules.clone(),
        };
        let bytes = serde_json::to_vec(&file).map_err(|e| format!("approval rules: {e}"))?;
        let tmp = parent.join(format!(".tmp-{}", random_hex(6)));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("cannot write approval rules: {e}"))?;
        if let Err(e) = f.write_all(&bytes).and_then(|_| f.sync_all()) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("cannot write approval rules: {e}"));
        }
        drop(f);
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("cannot replace approval rules: {e}")
        })
    }

    fn record(&self, q: &Question, answer: Answer, detail: String) {
        let e = ApprovalEvent {
            at: now_ms(),
            kind: q.kind.clone(),
            key: q.key.clone(),
            action: q.action.clone(),
            risk: q.risk.clone(),
            answer: answer.as_str().to_string(),
            detail,
            taint: q.taint,
        };
        if let Ok(mut v) = self.events.lock() {
            v.push(e);
        }
    }

    /// Ask (or reuse a project rule). Rules are exact keys; "always" for one
    /// action never covers a different action. Tainted questions never become
    /// reusable rules.
    pub fn ask(&self, q: Question) -> Answer {
        if !q.taint
            && let Ok(rules) = self.rules.lock()
            && let Some(decision) = rules.get(&q.key)
        {
            let answer = match decision {
                RuleDecision::Allow => Answer::Always,
                RuleDecision::Deny => Answer::Never,
            };
            let detail = match decision {
                RuleDecision::Allow => "used saved allow rule for this project".to_string(),
                RuleDecision::Deny => "used saved deny rule for this project".to_string(),
            };
            drop(rules);
            self.record(&q, answer, detail);
            return answer;
        }
        let _prompt = self.prompt_lock.lock().ok();
        // Another thread may have saved a rule while we waited.
        if !q.taint
            && let Ok(rules) = self.rules.lock()
            && let Some(decision) = rules.get(&q.key)
        {
            let answer = match decision {
                RuleDecision::Allow => Answer::Always,
                RuleDecision::Deny => Answer::Never,
            };
            drop(rules);
            self.record(&q, answer, "used saved rule for this project".into());
            return answer;
        }
        let prior = {
            let mut c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
            let n = c.entry(q.key.clone()).or_insert(0);
            let prior = *n;
            *n = n.saturating_add(1);
            prior
        };
        let mut answer = self.approver.answer(&q, prior + 1);
        let mut detail = match answer {
            Answer::Once => "approved once".to_string(),
            Answer::Always => {
                if q.taint {
                    "approved once (tainted sends always ask)".to_string()
                } else {
                    "approved always for this project".to_string()
                }
            }
            Answer::Never => "denied".to_string(),
        };
        if answer == Answer::Once && prior + 1 >= RULE_AFTER {
            let already = self
                .offered
                .lock()
                .map(|mut s| !s.insert(q.key.clone()))
                .unwrap_or(true);
            if !already && self.approver.confirm_rule(&q) {
                answer = Answer::Always;
                detail = "approved always after confirming the repeated-question rule".into();
            }
        }
        if !q.taint && answer != Answer::Once {
            let mut rules = self.rules.lock().unwrap_or_else(|e| e.into_inner());
            let decision = if answer == Answer::Always {
                RuleDecision::Allow
            } else {
                RuleDecision::Deny
            };
            let previous = rules.insert(q.key.clone(), decision);
            if let Err(e) = self.save(&rules) {
                if let Some(old) = previous {
                    rules.insert(q.key.clone(), old);
                } else {
                    rules.remove(&q.key);
                }
                if answer == Answer::Always {
                    answer = Answer::Once;
                }
                detail = format!("{detail}; rule not saved: {e}");
            }
        }
        self.record(&q, answer, detail);
        answer
    }

    pub fn drain_events(&self) -> Vec<ApprovalEvent> {
        self.events
            .lock()
            .map(|mut v| std::mem::take(&mut *v))
            .unwrap_or_default()
    }

    pub fn events(&self) -> Vec<ApprovalEvent> {
        self.events.lock().map(|v| v.clone()).unwrap_or_default()
    }
}

pub fn project_key(project: &Path) -> String {
    let mut h = Sha256::new();
    h.update(project.to_string_lossy().as_bytes());
    let d = h.finalize();
    let mut s = String::new();
    for b in d.iter().take(8) {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut b);
    }
    let mut s = String::new();
    for x in b {
        use std::fmt::Write;
        let _ = write!(&mut s, "{x:02x}");
    }
    s
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Host side of the approval socket (`/run/guard/approve.sock` in the box).
pub struct ApprovalSocket {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ApprovalSocket {
    pub fn start(path: &Path, service: Arc<ApprovalService>) -> io::Result<Self> {
        let _ = fs::remove_file(path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let listener = UnixListener::bind(path)?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let path_buf = path.to_path_buf();
        let handle = std::thread::spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let service = service.clone();
                        std::thread::spawn(move || {
                            let _ = serve_approval(stream, service);
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        Ok(Self {
            path: path_buf,
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for ApprovalSocket {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

fn serve_approval(mut stream: UnixStream, service: Arc<ApprovalService>) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(ASK_TIMEOUT + Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 128 * 1024 {
            break;
        }
        if buf.contains(&b'\n') {
            break;
        }
    }
    let line = String::from_utf8_lossy(&buf);
    let q: Question = match serde_json::from_str(line.trim()) {
        Ok(q) => q,
        Err(_) => {
            let _ = stream.write_all(b"\"never\"\n");
            let _ = stream.flush();
            return Ok(());
        }
    };
    let a = service.ask(q);
    let out = serde_json::to_vec(&a).unwrap_or_else(|_| b"\"never\"".to_vec());
    stream.write_all(&out)?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    let _ = stream.shutdown(Shutdown::Write);
    Ok(())
}

/// Client used inside the box by the relay. Any failure fails closed (never).
pub fn ask_over_socket(path: &Path, q: &Question) -> Answer {
    let Ok(mut stream) = UnixStream::connect(path) else {
        return Answer::Never;
    };
    let _ = stream.set_read_timeout(Some(ASK_TIMEOUT + Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let Ok(line) = serde_json::to_string(q) else {
        return Answer::Never;
    };
    if stream.write_all(line.as_bytes()).is_err()
        || stream.write_all(b"\n").is_err()
        || stream.flush().is_err()
    {
        return Answer::Never;
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.contains(&b'\n') || buf.len() > 4096 {
                    break;
                }
            }
            Err(_) => return Answer::Never,
        }
    }
    serde_json::from_slice::<Answer>(
        buf.iter()
            .copied()
            .take_while(|b| *b != b'\n')
            .collect::<Vec<_>>()
            .as_slice(),
    )
    .unwrap_or(Answer::Never)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn question(key: &str, taint: bool) -> Question {
        Question {
            kind: if taint { "taint" } else { "network" }.into(),
            key: key.into(),
            risk: "high".into(),
            action: "POST example.test/path".into(),
            location: "sandbox".into(),
            amount: "1 request".into(),
            sentence: "test".into(),
            taint,
        }
    }

    #[test]
    fn once_always_never_rules_are_exact_and_persisted() {
        let d = tempfile::tempdir().unwrap();
        let project = d.path().join("project");
        fs::create_dir_all(&project).unwrap();
        let root = d.path().join("approvals");
        let scripted = Arc::new(ScriptedApprover::new(
            vec![
                Answer::Once,
                Answer::Always,
                Answer::Never,
                Answer::Always,
                Answer::Never,
            ],
            Answer::Never,
        ));
        let svc = ApprovalService::new(&project, Some(&root), scripted.clone()).unwrap();
        let q1 = question("network:a", false);
        assert_eq!(svc.ask(q1.clone()), Answer::Once);
        assert_eq!(svc.ask(q1.clone()), Answer::Always);
        assert_eq!(svc.ask(q1.clone()), Answer::Always); // cached rule
        let q2 = question("network:b", false);
        assert_eq!(svc.ask(q2.clone()), Answer::Never);
        assert_eq!(svc.ask(q2.clone()), Answer::Never); // cached deny
        // Tainted questions are never stored as reusable always rules.
        let qt = question("taint:a", true);
        assert_eq!(svc.ask(qt.clone()), Answer::Always);
        assert_eq!(svc.ask(qt.clone()), Answer::Never);
        // A saved allow rule never bypasses a tainted-session question.
        let mut tq = q1.clone();
        tq.taint = true;
        tq.kind = "taint".into();
        assert_eq!(svc.ask(tq), Answer::Never);
        assert_eq!(scripted.asked().len(), 6);

        // New service reloads saved allow/deny rules.
        let scripted2 = Arc::new(ScriptedApprover::new(vec![], Answer::Never));
        let svc2 = ApprovalService::new(&project, Some(&root), scripted2.clone()).unwrap();
        assert_eq!(svc2.ask(q1), Answer::Always);
        assert_eq!(svc2.ask(q2), Answer::Never);
        assert!(scripted2.asked().is_empty());
    }

    #[test]
    fn third_yes_can_confirm_a_rule_only_when_user_confirms() {
        let d = tempfile::tempdir().unwrap();
        let project = d.path().join("project");
        fs::create_dir_all(&project).unwrap();
        let scripted = Arc::new(
            ScriptedApprover::new(
                vec![Answer::Once, Answer::Once, Answer::Once, Answer::Once],
                Answer::Never,
            )
            .with_confirm(true),
        );
        let svc = ApprovalService::new(&project, None, scripted).unwrap();
        let q = question("network:repeat", false);
        assert_eq!(svc.ask(q.clone()), Answer::Once);
        assert_eq!(svc.ask(q.clone()), Answer::Once);
        assert_eq!(svc.ask(q.clone()), Answer::Always);
        assert_eq!(svc.ask(q.clone()), Answer::Always);
        let evs = svc.events();
        assert!(evs.iter().any(|e| e.detail.contains("confirming")));
    }

    #[test]
    fn socket_round_trip_and_fail_closed() {
        let d = tempfile::tempdir().unwrap();
        let project = d.path().join("project");
        fs::create_dir_all(&project).unwrap();
        let scripted = Arc::new(ScriptedApprover::new(vec![Answer::Once], Answer::Never));
        let svc = Arc::new(ApprovalService::new(&project, None, scripted).unwrap());
        let sock = d.path().join("approve.sock");
        let handle = ApprovalSocket::start(&sock, svc.clone()).unwrap();
        let q = question("network:s", false);
        assert_eq!(ask_over_socket(&sock, &q), Answer::Once);
        // Missing socket fails closed.
        assert_eq!(
            ask_over_socket(&d.path().join("missing.sock"), &q),
            Answer::Never
        );
        drop(handle);
        assert!(!sock.exists());
    }

    #[test]
    fn desktop_choices_map_fail_closed() {
        assert_eq!(answer_from_desktop(0, "Allow once\n"), Answer::Once);
        assert_eq!(
            answer_from_desktop(0, "Always for this project\n"),
            Answer::Always
        );
        assert_eq!(answer_from_desktop(0, "Never\n"), Answer::Never);
        assert_eq!(answer_from_desktop(0, "something else\n"), Answer::Never);
        assert_eq!(answer_from_desktop(0, ""), Answer::Never);
        assert_eq!(answer_from_desktop(1, "Allow once\n"), Answer::Never);
        assert_eq!(answer_from_desktop(5, "Never\n"), Answer::Never);
    }

    #[test]
    fn desktop_approver_runs_zenity_and_fails_closed() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let write_script = |name: &str, body: &str| -> PathBuf {
            let p = d.path().join(name);
            fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
            p
        };
        let q = question("network:d", false);
        let once = DesktopApprover {
            bin: write_script("zenity-once", "printf 'Allow once\\n'; exit 0"),
            timeout: Duration::from_secs(5),
        };
        assert_eq!(once.answer(&q, 1), Answer::Once);
        let always = DesktopApprover {
            bin: write_script("zenity-always", "printf 'Always for this project\\n'"),
            timeout: Duration::from_secs(5),
        };
        assert_eq!(always.answer(&q, 1), Answer::Always);
        let timeout = DesktopApprover {
            bin: write_script("zenity-timeout", "printf 'Never\\n'; exit 5"),
            timeout: Duration::from_secs(5),
        };
        assert_eq!(timeout.answer(&q, 1), Answer::Never);
        let missing = DesktopApprover {
            bin: d.path().join("no-such-zenity"),
            timeout: Duration::from_secs(5),
        };
        assert_eq!(missing.answer(&q, 1), Answer::Never);
        assert!(!missing.confirm_rule(&q));
        let yes = DesktopApprover {
            bin: write_script("zenity-yes", "exit 0"),
            timeout: Duration::from_secs(5),
        };
        assert!(yes.confirm_rule(&q));
        let no = DesktopApprover {
            bin: write_script("zenity-no", "exit 1"),
            timeout: Duration::from_secs(5),
        };
        assert!(!no.confirm_rule(&q));
        let args = once.question_args(&q, 4);
        assert!(args.iter().any(|a| a == "--radiolist"));
        assert!(args.iter().any(|a| a == "--print-column=2"));
        assert!(args.iter().any(|a| a == "--timeout=5"));
        assert!(args.iter().any(|a| a.contains("you said yes 4 times")));
    }

    #[test]
    fn window_approver_round_trip_and_fail_closed() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("window-approve.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let mut handled = 0;
            while handled < 6 {
                let (mut s, _) = listener.accept().unwrap();
                let mut line = String::new();
                let mut buf = [0u8; 512];
                loop {
                    let n = s.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    line.push_str(&String::from_utf8_lossy(&buf[..n]));
                    if line.contains('\n') {
                        break;
                    }
                }
                if line.trim().is_empty() {
                    let _ = s.shutdown(Shutdown::Write);
                    continue;
                }
                handled += 1;
                let req: WindowRequest = serde_json::from_str(line.trim()).unwrap();
                match (req.confirm, req.question.key.as_str()) {
                    (true, "yes") => {
                        let r = WindowReply {
                            answer: None,
                            confirm: Some(true),
                        };
                        s.write_all(serde_json::to_string(&r).unwrap().as_bytes())
                            .unwrap();
                    }
                    (true, _) => {
                        let r = WindowReply {
                            answer: None,
                            confirm: Some(false),
                        };
                        s.write_all(serde_json::to_string(&r).unwrap().as_bytes())
                            .unwrap();
                    }
                    (false, "once") => {
                        let r = WindowReply {
                            answer: Some(Answer::Once),
                            confirm: None,
                        };
                        s.write_all(serde_json::to_string(&r).unwrap().as_bytes())
                            .unwrap();
                    }
                    (false, "always") => {
                        let r = WindowReply {
                            answer: Some(Answer::Always),
                            confirm: None,
                        };
                        s.write_all(serde_json::to_string(&r).unwrap().as_bytes())
                            .unwrap();
                    }
                    (false, "mismatch") => {
                        let r = WindowReply {
                            answer: None,
                            confirm: Some(true),
                        };
                        s.write_all(serde_json::to_string(&r).unwrap().as_bytes())
                            .unwrap();
                    }
                    (false, _) => s.write_all(b"not-json").unwrap(),
                }
                s.write_all(b"\n").unwrap();
            }
        });
        assert!(WindowApprover::available(&sock));
        let w = WindowApprover::with_timeout(&sock, Duration::from_secs(2));
        assert_eq!(w.answer(&question("once", false), 1), Answer::Once);
        assert_eq!(w.answer(&question("always", false), 4), Answer::Always);
        assert_eq!(w.answer(&question("mismatch", false), 1), Answer::Never);
        assert_eq!(w.answer(&question("garbage", false), 1), Answer::Never);
        assert!(w.confirm_rule(&question("yes", false)));
        assert!(!w.confirm_rule(&question("no", false)));
        server.join().unwrap();
        // Missing socket and wrong reply fail closed.
        assert_eq!(
            WindowApprover::new(d.path().join("missing.sock")).answer(&question("once", false), 1),
            Answer::Never
        );
        assert!(
            !WindowApprover::new(d.path().join("missing.sock"))
                .confirm_rule(&question("yes", false))
        );
        // A listener that accepts but never answers times out to never.
        let slow = d.path().join("slow.sock");
        let slow_listener = UnixListener::bind(&slow).unwrap();
        let slow_thread = std::thread::spawn(move || {
            let (_s, _) = slow_listener.accept().unwrap();
            std::thread::sleep(Duration::from_millis(300));
        });
        let quick = WindowApprover::with_timeout(&slow, Duration::from_millis(80));
        assert_eq!(quick.answer(&question("once", false), 1), Answer::Never);
        assert!(!quick.confirm_rule(&question("yes", false)));
        slow_thread.join().unwrap();
        // A stale socket file (listener gone) is not treated as a live window.
        let stale = d.path().join("stale.sock");
        let stale_listener = UnixListener::bind(&stale).unwrap();
        drop(stale_listener);
        assert!(stale.exists());
        assert!(!WindowApprover::available(&stale));
    }

    #[test]
    fn mac_desktop_choices_map_and_script_is_quoted() {
        assert_eq!(
            answer_from_osascript(0, "btn:Allow once gave:false\n"),
            Answer::Once
        );
        assert_eq!(
            answer_from_osascript(0, "btn:Always for this project gave:false\n"),
            Answer::Always
        );
        assert_eq!(
            answer_from_osascript(0, "btn:Never gave:false\n"),
            Answer::Never
        );
        assert_eq!(
            answer_from_osascript(0, "btn:Never gave:true\n"),
            Answer::Never
        );
        assert_eq!(
            answer_from_osascript(1, "btn:Allow once gave:false"),
            Answer::Never
        );
        let text = apple_script_text("a \"b\" \\ c\nd");
        assert_eq!(text, "\"a \\\"b\\\" \\\\ c\" & return & \"d\"");
    }

    #[test]
    fn mac_desktop_approver_runs_osascript_and_fails_closed() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let write_script = |name: &str, body: &str| -> PathBuf {
            let p = d.path().join(name);
            fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
            p
        };
        let q = question("network:m", false);
        let once = MacDesktopApprover {
            bin: write_script("osa-once", "printf 'btn:Allow once gave:false\\n'; exit 0"),
            timeout: Duration::from_secs(5),
        };
        assert_eq!(once.answer(&q, 1), Answer::Once);
        let always = MacDesktopApprover {
            bin: write_script(
                "osa-always",
                "printf 'btn:Always for this project gave:false\\n'",
            ),
            timeout: Duration::from_secs(5),
        };
        assert_eq!(always.answer(&q, 1), Answer::Always);
        let gaveup = MacDesktopApprover {
            bin: write_script("osa-gaveup", "printf 'btn:Allow once gave:true\\n'"),
            timeout: Duration::from_secs(5),
        };
        assert_eq!(gaveup.answer(&q, 1), Answer::Never);
        let missing = MacDesktopApprover {
            bin: d.path().join("no-such-osascript"),
            timeout: Duration::from_secs(5),
        };
        assert_eq!(missing.answer(&q, 1), Answer::Never);
        assert!(!missing.confirm_rule(&q));
        let yes = MacDesktopApprover {
            bin: write_script("osa-yes", "printf 'btn:Always allow gave:false\\n'"),
            timeout: Duration::from_secs(5),
        };
        assert!(yes.confirm_rule(&q));
        let no = MacDesktopApprover {
            bin: write_script("osa-no", "printf 'btn:No gave:false\\n'"),
            timeout: Duration::from_secs(5),
        };
        assert!(!no.confirm_rule(&q));
        let script = once.question_script(&q, 4);
        assert!(script.contains("display dialog"));
        assert!(script.contains("default button \"Never\""));
        assert!(script.contains("giving up after 5"));
        assert!(script.contains("you said yes 4 times"));
        let confirm = once.confirm_script(&q);
        assert!(confirm.contains("Always allow"));
        assert!(confirm.contains("default button \"No\""));
    }

    #[test]
    fn deny_approver_and_corrupt_store_fail_closed() {
        let d = tempfile::tempdir().unwrap();
        let project = d.path().join("project");
        fs::create_dir_all(&project).unwrap();
        let svc = ApprovalService::new(&project, None, Arc::new(DenyApprover)).unwrap();
        assert_eq!(svc.ask(question("network:x", false)), Answer::Never);
        let root = d.path().join("approvals");
        fs::create_dir_all(&root).unwrap();
        let key = project_key(&fs::canonicalize(&project).unwrap());
        fs::write(root.join(format!("{key}.json")), b"not json").unwrap();
        assert!(ApprovalService::new(&project, Some(&root), Arc::new(DenyApprover)).is_err());
    }
}
