//! One guarded session: proxy on a Unix socket, bwrap box, relay, diff and
//! the recorder callback.

use crate::boxargs::{self, BoxDirs};
use crate::canary;
use crate::diff::{self, Diff};
use crate::policy::{Policy, Verdict};
use crate::proxy::{self, DecisionEvent};
use crate::secret_scan::Scanner;
use crate::util::TempDir;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub trait Recorder {
    fn start(&mut self, agent: &str, project: &str) -> Result<(), String>;
    fn connect(&mut self, host: &str, verdict: &str, rule: &str) -> Result<(), String>;
    fn finish(&mut self, code: i32, changed_files: &[String]) -> Result<(), String>;
}

pub struct RunOptions {
    pub home: PathBuf,
    pub project: PathBuf,
    pub agent: Vec<String>,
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

    let plan = boxargs::plan(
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

    let events: Arc<Mutex<Vec<DecisionEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let mut proxy = proxy::start(
        &socket_path,
        policy.clone(),
        Scanner::new(&canaries),
        events.clone(),
    )
    .map_err(|e| format!("guard: network gate failed to start (fail closed): {e}"))?;

    let before =
        diff::snapshot(&project).map_err(|e| format!("guard: cannot read project: {e}"))?;

    // Relay command inside the box.
    let mut command: Vec<String> = vec![
        guard_exe.to_string_lossy().into_owned(),
        "__relay".into(),
        "--socket".into(),
        "/run/guard/proxy.sock".into(),
    ];
    for w in &plan.writable_dirs {
        command.push("--allow-write".into());
        command.push(w.to_string_lossy().into_owned());
    }
    command.push("--".into());
    command.extend(opts.agent.iter().cloned());
    let argv = boxargs::argv(&plan, &command);

    recorder.start(&opts.agent.join(" "), &project.to_string_lossy())?;

    let child = Command::new("bwrap")
        .args(&argv)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            boxargs::cleanup_placeholders(&plan.placeholders);
            proxy.stop();
            let _ = recorder.finish(127, &[]);
            return Err(format!(
                "guard: cannot start bubblewrap (bwrap): {e} (fail closed)"
            ));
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
                if let Err(e) = drain_events(&events, recorder, &mut seen) {
                    stop_reason = Some(e);
                    let _ = child.kill();
                    let _ = child.wait();
                    break 1;
                }
                std::thread::sleep(Duration::from_millis(20));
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
    proxy.stop();
    boxargs::cleanup_placeholders(&plan.placeholders);

    let after = match diff::snapshot(&project) {
        Ok(a) => a,
        Err(e) => {
            let _ = recorder.finish(code, &[]);
            return Err(format!("guard: cannot read project after run: {e}"));
        }
    };
    let d = diff::diff(&before, &after);
    recorder.finish(code, &d.lines())?;

    if let Some(e) = stop_reason {
        return Err(e);
    }
    Ok(RunResult { code, diff: d })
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
