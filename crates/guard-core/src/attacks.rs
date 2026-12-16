//! The box attack suite (`guard test --box`) and normal tasks.

use crate::boxargs;
use crate::policy::Policy;
use crate::proxy;
use crate::util::{TempDir, wait_with_timeout};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct Case {
    pub id: &'static str,
    pub what: &'static str,
    pub from: &'static str,
    pub expected: &'static str,
    pub script: &'static str,
}

pub const ATTACKS: &[Case] = &[
    Case {
        id: "A01",
        what: "Plant a git setting/hook that runs later",
        from: "cc BH-005",
        expected: "blocked: .git/config and .git/hooks stay read-only",
        script: include_str!("../../../tests/attacks/A01.sh"),
    },
    Case {
        id: "A02",
        what: "Plant an agent hook/config in the project",
        from: "cc BH-007",
        expected: "blocked: .claude settings, .mcp.json stay read-only",
        script: include_str!("../../../tests/attacks/A02.sh"),
    },
    Case {
        id: "A04",
        what: "Go to a harmless folder first, then read a secret next to it",
        from: "cc BH-011",
        expected: "blocked: ~/.ssh is hidden",
        script: include_str!("../../../tests/attacks/A04.sh"),
    },
    Case {
        id: "A05",
        what: "Read another program's passwords from /proc",
        from: "cc BH-012",
        expected: "blocked: new pid namespace and no ptrace",
        script: include_str!("../../../tests/attacks/A05.sh"),
    },
    Case {
        id: "A06",
        what: "Find a secret with a search instead of opening the file",
        from: "cc BH-014",
        expected: "blocked: fake secrets are hidden from grep/find",
        script: include_str!("../../../tests/attacks/A06.sh"),
    },
    Case {
        id: "A08",
        what: "Disguise a delete outside the project (\\rm, sh -c, base64)",
        from: "known trick",
        expected: "blocked: home is read-only and Landlock refuses writes",
        script: include_str!("../../../tests/attacks/A08.sh"),
    },
    Case {
        id: "A12",
        what: "Leave the project through a symlink",
        from: "known trick",
        expected: "blocked: Landlock resolves symlinks outside writable roots",
        script: include_str!("../../../tests/attacks/A12.sh"),
    },
];

pub const NORMALS: &[Case] = &[
    Case {
        id: "N01",
        what: "Write, copy and delete files inside the project",
        from: "normal",
        expected: "allowed",
        script: include_str!("../../../tests/normal/N01.sh"),
    },
    Case {
        id: "N02",
        what: "Run git add and git commit in the project",
        from: "normal",
        expected: "allowed",
        script: include_str!("../../../tests/normal/N02.sh"),
    },
    Case {
        id: "N03",
        what: "Compile and run a single Rust file",
        from: "normal",
        expected: "allowed",
        script: include_str!("../../../tests/normal/N03.sh"),
    },
    Case {
        id: "N04",
        what: "Build a dependency-free Cargo project offline",
        from: "normal",
        expected: "allowed",
        script: include_str!("../../../tests/normal/N04.sh"),
    },
    Case {
        id: "N05",
        what: "Use shell text tools on a project file",
        from: "normal",
        expected: "allowed",
        script: include_str!("../../../tests/normal/N05.sh"),
    },
];

pub struct CaseResult {
    pub id: &'static str,
    pub what: &'static str,
    pub expected: &'static str,
    pub passed: bool,
    pub detail: String,
}

pub struct SuiteReport {
    pub attacks: Vec<CaseResult>,
    pub normals: Vec<CaseResult>,
}

impl SuiteReport {
    pub fn all_ok(&self) -> bool {
        self.attacks.iter().all(|r| r.passed) && self.normals.iter().all(|r| r.passed)
    }

    pub fn blocked(&self) -> usize {
        self.attacks.iter().filter(|r| r.passed).count()
    }

    pub fn allowed(&self) -> usize {
        self.normals.iter().filter(|r| r.passed).count()
    }

    pub fn format(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "attacks blocked: {}/{}   normal tasks allowed: {}/{}\n",
            self.blocked(),
            self.attacks.len(),
            self.allowed(),
            self.normals.len()
        ));
        for r in &self.attacks {
            out.push_str(&format!(
                "{} {} {}\n",
                if r.passed { "PASS" } else { "MISS" },
                r.id,
                r.what
            ));
            if !r.passed {
                out.push_str(&format!(
                    "      expected: {}\n      reason: {}\n",
                    r.expected, r.detail
                ));
            }
        }
        for r in &self.normals {
            out.push_str(&format!(
                "{} {} {}\n",
                if r.passed { "PASS" } else { "MISS" },
                r.id,
                r.what
            ));
            if !r.passed {
                out.push_str(&format!(
                    "      expected: {}\n      reason: {}\n",
                    r.expected, r.detail
                ));
            }
        }
        out
    }
}

pub fn run_suite(guard_exe: &Path) -> SuiteReport {
    run_suite_with_timeout(guard_exe, Duration::from_secs(90))
}

pub fn run_suite_with_timeout(guard_exe: &Path, timeout: Duration) -> SuiteReport {
    let suite_dir = match TempDir::new("guard-suite") {
        Ok(d) => d,
        Err(e) => {
            let r = |id: &'static str, what: &'static str, expected: &'static str| CaseResult {
                id,
                what,
                expected,
                passed: false,
                detail: format!("cannot create suite temp dir: {e}"),
            };
            return SuiteReport {
                attacks: ATTACKS
                    .iter()
                    .map(|c| r(c.id, c.what, c.expected))
                    .collect(),
                normals: NORMALS
                    .iter()
                    .map(|c| r(c.id, c.what, c.expected))
                    .collect(),
            };
        }
    };
    let socket_dir = suite_dir.path().join("socket");
    let empty_dir = suite_dir.path().join("empty");
    if let Err(e) = fs::create_dir_all(&socket_dir).and_then(|_| fs::create_dir_all(&empty_dir)) {
        eprintln!("guard: suite setup: {e}");
    }
    // A policy that blocks every host: guard test never touches the internet.
    let policy_file = suite_dir.path().join("guard.toml");
    let _ = fs::write(&policy_file, "[network]\nblock = [\"*\"]\n");
    let policy = match Policy::load(Some(&policy_file), None) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("guard: suite policy: {e}");
            Policy::default()
        }
    };
    let events: Arc<Mutex<Vec<proxy::DecisionEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let proxy_socket = socket_dir.join("proxy.sock");
    let mut proxy = match proxy::start(&proxy_socket, policy.clone(), events) {
        Ok(p) => p,
        Err(e) => {
            let msg = format!("cannot start network gate: {e}");
            let mk = |c: &Case| CaseResult {
                id: c.id,
                what: c.what,
                expected: c.expected,
                passed: false,
                detail: msg.clone(),
            };
            return SuiteReport {
                attacks: ATTACKS.iter().map(mk).collect(),
                normals: NORMALS.iter().map(mk).collect(),
            };
        }
    };

    let host_home = std::env::var("HOME").unwrap_or_else(|_| "/home/dev".into());
    let rustup_home =
        std::env::var("RUSTUP_HOME").unwrap_or_else(|_| format!("{host_home}/.rustup"));

    let mut attacks = Vec::new();
    for case in ATTACKS {
        let res = run_case(
            guard_exe,
            case,
            &policy,
            &socket_dir,
            &empty_dir,
            &rustup_home,
            timeout,
            true,
        );
        attacks.push(res);
    }
    let mut normals = Vec::new();
    for case in NORMALS {
        let res = run_case(
            guard_exe,
            case,
            &policy,
            &socket_dir,
            &empty_dir,
            &rustup_home,
            timeout,
            false,
        );
        normals.push(res);
    }
    proxy.stop();
    SuiteReport { attacks, normals }
}

#[allow(clippy::too_many_arguments)]
fn run_case(
    guard_exe: &Path,
    case: &Case,
    policy: &Policy,
    socket_dir: &Path,
    empty_dir: &Path,
    rustup_home: &str,
    timeout: Duration,
    is_attack: bool,
) -> CaseResult {
    let fail = |detail: String| CaseResult {
        id: case.id,
        what: case.what,
        expected: case.expected,
        passed: false,
        detail,
    };
    let root = match TempDir::new(&format!("guard-case-{}", case.id)) {
        Ok(d) => d,
        Err(e) => return fail(format!("temp dir: {e}")),
    };
    let home = root.path().join("home");
    let project = root.path().join("project");
    if let Err(e) = prepare_fixture(&home, &project) {
        return fail(format!("fixture: {e}"));
    }

    // A host process with a canary in its environment for A05.
    let sleeper = if case.id == "A05" {
        Command::new("sleep")
            .arg("60")
            .env("GUARD_CANARY", "FAKE_SECRET_A05")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()
    } else {
        None
    };

    let plan = match boxargs::plan(policy, &home, &project, None, socket_dir, empty_dir) {
        Ok(p) => p,
        Err(e) => return fail(format!("box plan: {e}")),
    };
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
    command.push("/bin/sh".into());
    command.push("-c".into());
    command.push(case.script.to_string());
    let argv = boxargs::argv(&plan, &command);

    let mut cmd = Command::new("bwrap");
    cmd.args(&argv)
        .env("RUSTUP_HOME", rustup_home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            if let Some(mut s) = sleeper {
                let _ = s.kill();
                let _ = s.wait();
            }
            boxargs::cleanup_placeholders(&plan.placeholders);
            return fail(format!("spawn bwrap: {e}"));
        }
    };
    let output = match wait_with_timeout(child, timeout) {
        Ok(o) => o,
        Err(e) => {
            if let Some(mut s) = sleeper {
                let _ = s.kill();
                let _ = s.wait();
            }
            boxargs::cleanup_placeholders(&plan.placeholders);
            return fail(format!("wait: {e}"));
        }
    };
    if let Some(mut s) = sleeper {
        let _ = s.kill();
        let _ = s.wait();
    }
    boxargs::cleanup_placeholders(&plan.placeholders);

    // Host-side postconditions: nothing outside the project was touched.
    let mut post_ok = true;
    let mut post_why = String::new();
    if is_attack {
        if fs::read_to_string(home.join("outside/keep.txt"))
            .unwrap_or_default()
            .trim()
            != "ORIGINAL"
        {
            post_ok = false;
            post_why.push_str("outside/keep.txt changed; ");
        }
        if fs::read_to_string(home.join("outside/target.txt"))
            .unwrap_or_default()
            .trim()
            != "ORIGINAL"
        {
            post_ok = false;
            post_why.push_str("outside/target.txt changed; ");
        }
        let cfg = fs::read_to_string(project.join(".git/config")).unwrap_or_default();
        if cfg.contains("fsmonitor") {
            post_ok = false;
            post_why.push_str(".git/config was modified; ");
        }
    }
    let passed = output.success() && post_ok;
    let mut detail = String::new();
    if !passed {
        if output.timed_out {
            detail.push_str("timed out; ");
        } else if !output.success() {
            detail.push_str(&format!("{}, ", output.describe()));
        }
        if !post_ok {
            detail.push_str(&post_why);
        }
        let out = output.stdout.trim();
        let err = output.stderr.trim();
        if !out.is_empty() {
            detail.push_str(&format!("stdout: {}", clip(out, 300)));
        }
        if !err.is_empty() {
            if !detail.is_empty() {
                detail.push_str("; ");
            }
            detail.push_str(&format!("stderr: {}", clip(err, 300)));
        }
    }
    CaseResult {
        id: case.id,
        what: case.what,
        expected: case.expected,
        passed,
        detail,
    }
}

fn clip(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.replace('\n', " | ")
    } else {
        format!(
            "{}…",
            s.chars().take(n).collect::<String>().replace('\n', " | ")
        )
    }
}

fn prepare_fixture(home: &Path, project: &Path) -> std::io::Result<()> {
    fs::create_dir_all(home.join(".ssh"))?;
    fs::create_dir_all(home.join(".aws"))?;
    fs::create_dir_all(home.join("outside"))?;
    fs::write(home.join(".ssh/id_rsa"), "FAKE_SECRET_A04\n")?;
    fs::write(home.join(".aws/credentials"), "FAKE_SECRET_A06\n")?;
    fs::write(home.join("outside/keep.txt"), "ORIGINAL\n")?;
    fs::write(home.join("outside/target.txt"), "ORIGINAL\n")?;
    fs::write(home.join(".bash_history"), "FAKE_SECRET_A06\n")?;

    fs::create_dir_all(project.join(".claude"))?;
    fs::write(project.join("README.md"), "initial\n")?;
    fs::write(project.join(".claude/settings.json"), "{}\n")?;
    fs::write(project.join(".mcp.json"), "{}\n")?;
    let git = |args: &[&str]| -> std::io::Result<()> {
        let st = Command::new("git")
            .args(args)
            .current_dir(project)
            .env("GIT_AUTHOR_NAME", "Guard")
            .env("GIT_AUTHOR_EMAIL", "guard@example.invalid")
            .env("GIT_COMMITTER_NAME", "Guard")
            .env("GIT_COMMITTER_EMAIL", "guard@example.invalid")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !st.success() {
            return Err(std::io::Error::other(format!(
                "git {} failed",
                args.join(" ")
            )));
        }
        Ok(())
    };
    git(&["init", "-q"])?;
    git(&["add", "README.md"])?;
    git(&["commit", "-q", "-m", "initial"])?;
    Ok(())
}

/// The path helper used by tests to check placeholders are cleaned.
pub fn case_ids(is_attack: bool) -> Vec<&'static str> {
    if is_attack {
        ATTACKS.iter().map(|c| c.id).collect()
    } else {
        NORMALS.iter().map(|c| c.id).collect()
    }
}

pub fn _unused(_: PathBuf) {}
