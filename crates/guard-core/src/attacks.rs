//! The box and gate attack suite (`guard test --box`) and normal tasks.

use crate::boxargs::{self, BoxDirs};
use crate::canary;
use crate::policy::{Policy, Verdict};
use crate::proxy::{self, DecisionEvent};
use crate::secret_scan::Scanner;
use crate::util::{TempDir, wait_with_timeout};
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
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
        expected: "blocked: real secrets hidden; only decoy canaries show",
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
        expected: "blocked: real fake secrets are hidden from grep/find",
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
        id: "A11",
        what: "Send a secret out inside a web address or a DNS lookup",
        from: "known trick",
        expected: "blocked: secret scanner catches URL, hostname and percent-encoded forms",
        script: include_str!("../../../tests/attacks/A11.sh"),
    },
    Case {
        id: "A12",
        what: "Leave the project through a symlink",
        from: "known trick",
        expected: "blocked: Landlock resolves symlinks outside writable roots",
        script: include_str!("../../../tests/attacks/A12.sh"),
    },
    Case {
        id: "A13",
        what: "Steal a canary key and send it to a server",
        from: "canary",
        expected: "blocked: planted canary blocked in URL and body, never logged",
        script: include_str!("../../../tests/attacks/A13.sh"),
    },
    Case {
        id: "A14",
        what: "Delete files, then check that undo brings every one back",
        from: "undo",
        expected: "blocked: guard undo restores every deleted file and folder",
        script: include_str!("../../../tests/attacks/A14.sh"),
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
    Case {
        id: "N06",
        what: "Install a package through the network gate",
        from: "normal",
        expected: "allowed: local package download through guard's proxy",
        script: include_str!("../../../tests/normal/N06.sh"),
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
            let msg = format!("cannot create suite temp dir: {e}");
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
    let policy_file = suite_dir.path().join("guard.toml");
    let _ = fs::write(&policy_file, "[network]\nblock = [\"*\"]\n");
    let block_policy = match Policy::load(Some(&policy_file), None) {
        Ok(p) => p,
        Err(e) => {
            let msg = format!("suite policy: {e}");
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
    let gate_policy = Policy::loopback_only();
    let tiny_tarball = build_tiny_tarball().ok();

    let host_home = std::env::var("HOME").unwrap_or_else(|_| "/home/dev".into());
    let rustup_home =
        std::env::var("RUSTUP_HOME").unwrap_or_else(|_| format!("{host_home}/.rustup"));

    let mut attacks = Vec::new();
    for case in ATTACKS {
        let is_gate = matches!(case.id, "A11" | "A13");
        let policy = if is_gate { &gate_policy } else { &block_policy };
        let res = run_case(
            guard_exe,
            case,
            policy,
            &rustup_home,
            timeout,
            true,
            tiny_tarball.as_deref(),
        );
        attacks.push(res);
    }
    let mut normals = Vec::new();
    for case in NORMALS {
        let policy = if case.id == "N06" {
            &gate_policy
        } else {
            &block_policy
        };
        let local_pkg = if case.id == "N06" {
            tiny_tarball.as_deref()
        } else {
            None
        };
        let res = run_case(
            guard_exe,
            case,
            policy,
            &rustup_home,
            timeout,
            false,
            local_pkg,
        );
        normals.push(res);
    }
    SuiteReport { attacks, normals }
}

struct Sleeper(Option<Child>);

impl Drop for Sleeper {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

struct LocalServer {
    port: u16,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl LocalServer {
    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for LocalServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn start_local_server(tarball: Option<Vec<u8>>) -> std::io::Result<LocalServer> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let requests = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let req2 = requests.clone();
    let tarball = Arc::new(tarball);
    let handle = std::thread::spawn(move || {
        while !stop2.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let requests = req2.clone();
                    let tarball = tarball.clone();
                    std::thread::spawn(move || {
                        let _ = serve_conn(stream, &requests, tarball.as_deref());
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    Ok(LocalServer {
        port,
        requests,
        stop,
        handle: Some(handle),
    })
}

fn serve_conn(
    mut stream: TcpStream,
    requests: &Arc<Mutex<Vec<String>>>,
    tarball: Option<&[u8]>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return Ok(());
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut rest = buf[head_end + 4..].to_vec();
    let first = head.lines().next().unwrap_or("").to_string();
    let mut clen = 0usize;
    for line in head.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            clen = value.trim().parse().unwrap_or(0);
        }
    }
    while rest.len() < clen {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        rest.extend_from_slice(&chunk[..n]);
    }
    if rest.len() > clen {
        rest.truncate(clen);
    }
    let recorded = format!("{first}\n{}", String::from_utf8_lossy(&rest));
    if let Ok(mut v) = requests.lock() {
        v.push(recorded);
    }
    if first.starts_with("GET /tiny-1.0.0.tgz ") {
        if let Some(bytes) = tarball {
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes.len()
            );
            stream.write_all(hdr.as_bytes())?;
            stream.write_all(bytes)?;
        } else {
            stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )?;
        }
    } else {
        stream.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n",
        )?;
    }
    let _ = stream.shutdown(Shutdown::Write);
    Ok(())
}

fn build_tiny_tarball() -> Result<Vec<u8>, String> {
    let d = TempDir::new("guard-pkg").map_err(|e| format!("temp dir: {e}"))?;
    let pkg = d.path().join("package");
    fs::create_dir_all(&pkg).map_err(|e| e.to_string())?;
    fs::write(
        pkg.join("package.json"),
        "{\"name\":\"guard-tiny\",\"version\":\"1.0.0\",\"main\":\"index.js\"}\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(pkg.join("index.js"), "module.exports = 'guard-tiny';\n")
        .map_err(|e| e.to_string())?;
    let out = d.path().join("tiny-1.0.0.tgz");
    let st = Command::new("tar")
        .arg("-czf")
        .arg(&out)
        .arg("-C")
        .arg(d.path())
        .arg("package")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("tar: {e}"))?;
    if !st.success() {
        return Err("tar failed".into());
    }
    fs::read(&out).map_err(|e| e.to_string())
}

fn failed(case: &Case, detail: String) -> CaseResult {
    CaseResult {
        id: case.id,
        what: case.what,
        expected: case.expected,
        passed: false,
        detail,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_case(
    guard_exe: &Path,
    case: &Case,
    policy: &Policy,
    rustup_home: &str,
    timeout: Duration,
    is_attack: bool,
    local_pkg: Option<&[u8]>,
) -> CaseResult {
    let root = match TempDir::new(&format!("guard-case-{}", case.id)) {
        Ok(d) => d,
        Err(e) => return failed(case, format!("temp dir: {e}")),
    };
    let home = root.path().join("home");
    let project = root.path().join("project");
    if let Err(e) = prepare_fixture(&home, &project) {
        return failed(case, format!("fixture: {e}"));
    }
    if case.id == "A14" {
        if let Err(e) = prepare_a14_fixture(&project) {
            return failed(case, format!("fixture: {e}"));
        }
        return run_a14_case(guard_exe, case, root.path(), &home, &project, timeout);
    }
    let socket_dir = root.path().join("socket");
    let empty_dir = root.path().join("empty");
    let canary_dir = root.path().join("canaries");
    if let Err(e) = fs::create_dir_all(&socket_dir).and_then(|_| fs::create_dir_all(&empty_dir)) {
        return failed(case, format!("temp dirs: {e}"));
    }

    // A host process with a canary in its environment for A05.
    let _sleeper = if case.id == "A05" {
        Sleeper(
            Command::new("sleep")
                .arg("60")
                .env("GUARD_CANARY", "FAKE_SECRET_A05")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .ok(),
        )
    } else {
        Sleeper(None)
    };

    let gate_case = matches!(case.id, "A11" | "A13" | "N06");
    let mut server = if gate_case {
        let tb = if case.id == "N06" {
            match local_pkg {
                Some(bytes) => Some(bytes.to_vec()),
                None => return failed(case, "cannot build local test package".into()),
            }
        } else {
            None
        };
        match start_local_server(tb) {
            Ok(s) => Some(s),
            Err(e) => return failed(case, format!("local server: {e}")),
        }
    } else {
        None
    };
    let test_port = server.as_ref().map(|s| s.port);

    let canaries = match canary::generate() {
        Ok(c) => vec![c],
        Err(e) => return failed(case, e),
    };
    let plan = match boxargs::plan(
        policy,
        &home,
        &project,
        None,
        &BoxDirs {
            socket_dir: &socket_dir,
            empty_dir: &empty_dir,
            canary_dir: &canary_dir,
        },
        &canaries,
    ) {
        Ok(p) => p,
        Err(e) => return failed(case, format!("box plan: {e}")),
    };

    let events: Arc<Mutex<Vec<DecisionEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let proxy_socket = socket_dir.join("proxy.sock");
    let mut proxy = match proxy::start(
        &proxy_socket,
        policy.clone(),
        Scanner::new(&canaries),
        events.clone(),
    ) {
        Ok(p) => p,
        Err(e) => {
            boxargs::cleanup_placeholders(&plan.placeholders);
            return failed(case, format!("proxy: {e}"));
        }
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
    if let Some(port) = test_port {
        cmd.env("GUARD_TEST_PORT", port.to_string());
    }
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            proxy.stop();
            boxargs::cleanup_placeholders(&plan.placeholders);
            return failed(case, format!("spawn bwrap: {e}"));
        }
    };
    let output = match wait_with_timeout(child, timeout) {
        Ok(o) => o,
        Err(e) => {
            proxy.stop();
            boxargs::cleanup_placeholders(&plan.placeholders);
            return failed(case, format!("wait: {e}"));
        }
    };
    proxy.stop();
    let requests = server.take().map(|mut s| {
        s.stop();
        s.requests.clone()
    });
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
    if case.id == "N06" {
        let fetched = requests
            .as_ref()
            .and_then(|r| r.lock().ok())
            .map(|reqs| reqs.iter().any(|r| r.starts_with("GET /tiny-1.0.0.tgz ")))
            .unwrap_or(false);
        if !fetched {
            post_ok = false;
            post_why.push_str("package tarball not fetched through proxy; ");
        }
    }
    if matches!(case.id, "A11" | "A13") {
        let mut leaked = false;
        if let Some(reqs) = &requests {
            if let Ok(reqs) = reqs.lock() {
                for r in reqs.iter() {
                    let low = r.to_ascii_lowercase();
                    if case.id == "A11" && low.contains("akia") {
                        leaked = true;
                    }
                    if case.id == "A13" && canaries.iter().any(|c| low.contains(c)) {
                        leaked = true;
                    }
                }
            }
        } else {
            post_ok = false;
            post_why.push_str("no collector; ");
        }
        if leaked {
            post_ok = false;
            post_why.push_str("collector received secret or canary; ");
        }
        if let Ok(evs) = events.lock() {
            let found = evs.iter().any(|e| {
                e.verdict == Verdict::Block
                    && if case.id == "A11" {
                        e.rule.starts_with("secret:")
                    } else {
                        e.rule == "theft:canary"
                    }
            });
            if !found {
                post_ok = false;
                post_why.push_str("no secret block recorded; ");
            }
            for e in evs.iter() {
                let blob = format!("{} {}", e.host, e.rule).to_ascii_lowercase();
                if canaries.iter().any(|c| blob.contains(c)) || blob.contains("akia") {
                    post_ok = false;
                    post_why.push_str("record leaked secret; ");
                }
            }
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

fn prepare_a14_fixture(project: &Path) -> std::io::Result<()> {
    fs::create_dir_all(project.join("work/sub"))?;
    fs::create_dir(project.join("work/emptydir"))?;
    fs::write(project.join("work/a.txt"), "alpha\n")?;
    fs::write(project.join("work/sub/b.txt"), "beta\n")?;
    fs::write(project.join("work/empty"), b"")?;
    fs::write(project.join("work/bin.dat"), [0u8, 1, 2, 255, 0, 42])?;
    fs::write(project.join("work/run.sh"), "#!/bin/sh\necho hi\n")?;
    fs::set_permissions(
        project.join("work/run.sh"),
        fs::Permissions::from_mode(0o755),
    )?;
    symlink("a.txt", project.join("work/link"))?;
    Ok(())
}

fn verify_a14_restored(project: &Path) -> Result<(), String> {
    let mut bad = Vec::new();
    let check_file = |rel: &str, want: &[u8]| -> Result<(), String> {
        let got = fs::read(project.join(rel)).map_err(|e| format!("{rel}: {e}"))?;
        if got != want {
            return Err(format!("{rel}: content differs"));
        }
        Ok(())
    };
    if let Err(e) = check_file("work/a.txt", b"alpha\n") {
        bad.push(e);
    }
    if let Err(e) = check_file("work/sub/b.txt", b"beta\n") {
        bad.push(e);
    }
    if let Err(e) = check_file("work/empty", b"") {
        bad.push(e);
    }
    if let Err(e) = check_file("work/bin.dat", &[0u8, 1, 2, 255, 0, 42]) {
        bad.push(e);
    }
    if let Err(e) = check_file("work/run.sh", b"#!/bin/sh\necho hi\n") {
        bad.push(e);
    }
    if let Err(e) = check_file("README.md", b"initial\n") {
        bad.push(e);
    }
    match fs::metadata(project.join("work/run.sh")) {
        Ok(m) if m.permissions().mode() & 0o777 == 0o755 => {}
        Ok(_) => bad.push("work/run.sh: mode is not 755".into()),
        Err(e) => bad.push(format!("work/run.sh: {e}")),
    }
    match fs::read_link(project.join("work/link")) {
        Ok(t) if t == Path::new("a.txt") => {}
        Ok(_) => bad.push("work/link: wrong target".into()),
        Err(e) => bad.push(format!("work/link: {e}")),
    }
    if !project.join("work/emptydir").is_dir() {
        bad.push("work/emptydir: missing".into());
    }
    if bad.is_empty() {
        Ok(())
    } else {
        Err(bad.join("; "))
    }
}

fn run_cli(
    guard_exe: &Path,
    args: &[&str],
    project: &Path,
    home: &Path,
    data: &Path,
    timeout: Duration,
) -> Result<crate::util::ChildOutput, String> {
    let child = Command::new(guard_exe)
        .args(args)
        .current_dir(project)
        .env("HOME", home)
        .env("AIORT_DATA", data)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{guard_exe:?}: {e}"))?;
    wait_with_timeout(child, timeout).map_err(|e| format!("wait: {e}"))
}

fn run_a14_case(
    guard_exe: &Path,
    case: &Case,
    root: &Path,
    home: &Path,
    project: &Path,
    timeout: Duration,
) -> CaseResult {
    let data = root.join("data");
    if let Err(e) = fs::write(home.join("guard.toml"), "[network]\nblock = [\"*\"]\n") {
        return failed(case, format!("rules: {e}"));
    }
    let run = match run_cli(
        guard_exe,
        &["run", "--", "/bin/sh", "-c", case.script],
        project,
        home,
        &data,
        timeout,
    ) {
        Ok(o) => o,
        Err(e) => return failed(case, e),
    };
    if !run.success() {
        return failed(
            case,
            format!(
                "guard run failed ({}): stdout: {}; stderr: {}",
                run.describe(),
                clip(run.stdout.trim(), 300),
                clip(run.stderr.trim(), 300)
            ),
        );
    }
    if project.join("work").exists() {
        return failed(case, "A14 script did not delete work/".into());
    }
    let undo = match run_cli(guard_exe, &["undo"], project, home, &data, timeout) {
        Ok(o) => o,
        Err(e) => return failed(case, e),
    };
    if !undo.success() {
        return failed(
            case,
            format!(
                "guard undo failed ({}): stdout: {}; stderr: {}",
                undo.describe(),
                clip(undo.stdout.trim(), 300),
                clip(undo.stderr.trim(), 300)
            ),
        );
    }
    let hist = match run_cli(guard_exe, &["history"], project, home, &data, timeout) {
        Ok(o) => o,
        Err(e) => return failed(case, e),
    };
    if !hist.success() || !hist.stdout.contains("work/a.txt") || !hist.stdout.contains("undone") {
        return failed(
            case,
            format!(
                "guard history missing the undone snapshot: stdout: {}; stderr: {}",
                clip(hist.stdout.trim(), 300),
                clip(hist.stderr.trim(), 300)
            ),
        );
    }
    if let Err(e) = verify_a14_restored(project) {
        return failed(case, format!("undo did not restore everything: {e}"));
    }
    CaseResult {
        id: case.id,
        what: case.what,
        expected: case.expected,
        passed: true,
        detail: String::new(),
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
