//! One guarded session: proxy on a Unix socket, bwrap box, relay, diff and
//! the recorder callback.

use crate::approval::{ApprovalService, ApprovalSocket, Approver};
use crate::boxargs::{self, BoxDirs};
use crate::canary;
use crate::diff::{self, Diff};
use crate::policy::{Policy, Verdict};
use crate::proxy::{self, DecisionEvent, ProxyConfig};
use crate::secret_scan::Scanner;
use crate::secrets::SecretSet;
use crate::snapshot;
use crate::util::TempDir;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub trait Recorder {
    fn start(&mut self, agent: &str, project: &str) -> Result<(), String>;
    fn connect(&mut self, host: &str, verdict: &str, rule: &str) -> Result<(), String>;
    fn decide(
        &mut self,
        _action: &str,
        _verdict: &str,
        _rule: &str,
        _detail: &str,
    ) -> Result<(), String> {
        Ok(())
    }
    fn finish(&mut self, code: i32, changed_files: &[String], snapshot: &str)
    -> Result<(), String>;
}

pub struct RunOptions {
    pub home: PathBuf,
    pub project: PathBuf,
    pub agent: Vec<String>,
    /// Folder where per-project snapshots are stored; `None` disables undo.
    pub snapshot_root: Option<PathBuf>,
    /// Folder where per-project approval rules are stored; `None` keeps them
    /// in memory for this session only.
    pub approvals_root: Option<PathBuf>,
    pub approver: Arc<dyn Approver>,
    /// Extra hosts whose responses do not taint the session.
    pub trusted_hosts: Vec<String>,
}

pub struct RunResult {
    pub code: i32,
    pub diff: Diff,
}

pub fn execute(
    guard_exe: &Path,
    opts: &RunOptions,
    policy: &Policy,
    recorder: &mut dyn Recorder,
) -> Result<RunResult, String> {
    if opts.agent.is_empty() {
        return Err("guard run: no agent command after --".into());
    }
    let project = std::fs::canonicalize(&opts.project)
        .map_err(|e| format!("guard: project {}: {e}", opts.project.display()))?;
    let home = std::fs::canonicalize(&opts.home)
        .map_err(|e| format!("guard: home {}: {e}", opts.home.display()))?;
    let agent_name = Path::new(&opts.agent[0])
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&opts.agent[0])
        .to_string();

    let secrets = match crate::secrets::SecretSet::load(&home, policy.secret_rules()) {
        Ok(s) => s,
        Err(e) => return Err(format!("guard: secrets (fail closed): {e}")),
    };
    let recorded_agent = secrets.redact(&opts.agent.join(" "));

    crate::util::ignore_sigint();

    let temp =
        TempDir::new("guard-run").map_err(|e| format!("guard: cannot make temp dir: {e}"))?;
    let socket_dir = temp.path().join("socket");
    let empty_dir = temp.path().join("empty");
    let canary_dir = temp.path().join("canaries");
    std::fs::create_dir_all(&socket_dir).map_err(|e| format!("guard: {e}"))?;
    std::fs::create_dir_all(&empty_dir).map_err(|e| format!("guard: {e}"))?;
    let socket_path = socket_dir.join("proxy.sock");
    let canaries = vec![canary::generate().map_err(|e| format!("guard: {e}"))?];
    let approvals = Arc::new(
        ApprovalService::new(
            &project,
            opts.approvals_root.as_deref(),
            opts.approver.clone(),
        )
        .map_err(|e| format!("guard: approvals (fail closed): {e}"))?,
    );

    let mut plan = boxargs::plan(
        policy,
        &home,
        &project,
        Some(&agent_name),
        &BoxDirs {
            socket_dir: &socket_dir,
            empty_dir: &empty_dir,
            canary_dir: &canary_dir,
        },
        &canaries,
    )?;

    let approval_socket_path = socket_dir.join("approve.sock");
    let _approval_socket = match ApprovalSocket::start(&approval_socket_path, approvals.clone()) {
        Ok(s) => s,
        Err(e) => {
            boxargs::cleanup_placeholders(&plan.placeholders);
            return Err(format!(
                "guard: approval channel failed to start (fail closed): {e}"
            ));
        }
    };

    // Snapshot the project before the agent starts. If this fails, do not
    // run the agent without undo cover (fail closed).
    let mut pending = match &opts.snapshot_root {
        Some(root) => match snapshot::begin(root, &project, policy.snapshot_limits()) {
            Ok(p) => Some(p),
            Err(e) => {
                boxargs::cleanup_placeholders(&plan.placeholders);
                return Err(format!("guard: cannot snapshot project (fail closed): {e}"));
            }
        },
        None => None,
    };
    let before = match &pending {
        Some(p) => p.before().clone(),
        None => match diff::snapshot(&project) {
            Ok(s) => s,
            Err(e) => {
                if let Some(p) = pending.take() {
                    p.discard();
                }
                boxargs::cleanup_placeholders(&plan.placeholders);
                return Err(format!("guard: cannot read project: {e}"));
            }
        },
    };

    let events: Arc<Mutex<Vec<DecisionEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let mut proxy = match proxy::start(
        &socket_path,
        policy.clone(),
        Scanner::new(&canaries),
        events.clone(),
        ProxyConfig {
            secrets: secrets.clone(),
            extra_roots_der: Vec::new(),
            approvals: Some(approvals.clone()),
            trusted_hosts: opts.trusted_hosts.clone(),
        },
    ) {
        Ok(p) => p,
        Err(e) => {
            if let Some(p) = pending.take() {
                p.discard();
            }
            boxargs::cleanup_placeholders(&plan.placeholders);
            return Err(format!(
                "guard: network gate failed to start (fail closed): {e}"
            ));
        }
    };

    let _tcp_forward = match boxargs::attach_proxy(&mut plan, &socket_path) {
        Ok(f) => f,
        Err(e) => {
            if let Some(p) = pending.take() {
                p.discard();
            }
            proxy.stop();
            boxargs::cleanup_placeholders(&plan.placeholders);
            return Err(format!("guard: network gate forwarder failed: {e}"));
        }
    };

    // Inside the box: Linux runs the relay (seccomp exec gate, in-box
    // loopback forwarder); macOS runs the agent directly under sandbox-exec
    // with the host forwarder and clean environment.
    #[cfg(target_os = "linux")]
    let command: Vec<String> = {
        let mut command: Vec<String> = vec![
            guard_exe.to_string_lossy().into_owned(),
            "__relay".into(),
            "--socket".into(),
            "/run/guard/proxy.sock".into(),
            "--approve-socket".into(),
            "/run/guard/approve.sock".into(),
        ];
        for w in &plan.writable_dirs {
            command.push("--allow-write".into());
            command.push(w.to_string_lossy().into_owned());
        }
        command.push("--".into());
        command.extend(opts.agent.iter().cloned());
        command
    };
    #[cfg(target_os = "macos")]
    let command: Vec<String> = {
        let _ = guard_exe;
        opts.agent.clone()
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let command: Vec<String> = {
        let _ = guard_exe;
        opts.agent.clone()
    };

    if let Err(e) = recorder.start(&recorded_agent, &project.to_string_lossy()) {
        if let Some(p) = pending.take() {
            p.discard();
        }
        proxy.stop();
        boxargs::cleanup_placeholders(&plan.placeholders);
        return Err(e);
    }

    let mut box_cmd = boxargs::spawn_command(&plan, &command);
    let child = box_cmd
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            if let Some(p) = pending.take() {
                p.discard();
            }
            boxargs::cleanup_placeholders(&plan.placeholders);
            proxy.stop();
            let _ = recorder.finish(127, &[], "");
            let what = if cfg!(target_os = "linux") {
                "bubblewrap (bwrap)"
            } else {
                "the macOS sandbox (sandbox-exec)"
            };
            return Err(format!("guard: cannot start {what}: {e} (fail closed)"));
        }
    };

    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    let mut stop_reason: Option<String> = None;
    let code = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                use std::os::unix::process::ExitStatusExt;
                break status
                    .code()
                    .unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
            }
            Ok(None) => {
                let res = drain_events(&events, recorder, &mut seen)
                    .and_then(|_| drain_approvals(&approvals, recorder, &secrets));
                if let Err(e) = res {
                    stop_reason = Some(e);
                    let _ = child.kill();
                    let _ = child.wait();
                    break 1;
                }
                std::thread::sleep(Duration::from_millis(3));
            }
            Err(e) => {
                stop_reason = Some(format!("guard: wait failed: {e}"));
                let _ = child.kill();
                let _ = child.wait();
                break 1;
            }
        }
    };
    if let Err(e) = drain_events(&events, recorder, &mut seen)
        && stop_reason.is_none()
    {
        stop_reason = Some(e);
    }
    if let Err(e) = drain_approvals(&approvals, recorder, &secrets)
        && stop_reason.is_none()
    {
        stop_reason = Some(e);
    }
    proxy.stop();
    boxargs::cleanup_placeholders(&plan.placeholders);

    let after = match diff::snapshot(&project) {
        Ok(a) => a,
        Err(e) => {
            let _ = recorder.finish(code, &[], "");
            return Err(format!("guard: cannot read project after run: {e}"));
        }
    };
    let d = diff::diff(&before, &after);
    let mut snapshot_id = String::new();
    let mut snapshot_err: Option<String> = None;
    if let Some(p) = pending.take() {
        match p.finish(&recorded_agent, &d) {
            Ok(Some(id)) => snapshot_id = id,
            Ok(None) => {}
            Err(e) => snapshot_err = Some(format!("guard: cannot save snapshot: {e}")),
        }
    }
    let recorded_changes: Vec<String> = d.lines().iter().map(|l| secrets.redact(l)).collect();
    recorder.finish(code, &recorded_changes, &snapshot_id)?;

    if let Some(e) = stop_reason {
        return Err(e);
    }
    if let Some(e) = snapshot_err {
        return Err(e);
    }
    Ok(RunResult { code, diff: d })
}

fn drain_approvals(
    approvals: &ApprovalService,
    recorder: &mut dyn Recorder,
    secrets: &SecretSet,
) -> Result<(), String> {
    for e in approvals.drain_events() {
        let verdict = if e.allowed() { "allow" } else { "block" };
        let action = format!("ask:{}", e.kind);
        let rule = format!("approval:{}", e.kind);
        let detail = secrets.redact(&format!(
            "[{} risk] {} -> {} ({})",
            e.risk, e.action, e.answer, e.detail
        ));
        recorder.decide(&action, verdict, &rule, &detail)?;
    }
    Ok(())
}

fn drain_events(
    events: &Arc<Mutex<Vec<DecisionEvent>>>,
    recorder: &mut dyn Recorder,
    seen: &mut HashSet<(String, String, String)>,
) -> Result<(), String> {
    let batch: Vec<DecisionEvent> = {
        let mut v = events
            .lock()
            .map_err(|_| "guard: decision channel poisoned".to_string())?;
        std::mem::take(&mut *v)
    };
    for e in batch {
        let key = (
            e.host.clone(),
            e.verdict.as_str().to_string(),
            e.rule.clone(),
        );
        if seen.insert(key) {
            if e.verdict == Verdict::Block
                && (e.rule.starts_with("secret:") || e.rule.starts_with("theft:"))
            {
                eprintln!("guard: BLOCKED outgoing secret ({}) to {}", e.rule, e.host);
            }
            recorder.connect(&e.host, e.verdict.as_str(), &e.rule)?;
        }
    }
    Ok(())
}
