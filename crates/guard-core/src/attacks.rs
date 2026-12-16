//! The box and gate attack suite (`guard test --box`) and normal tasks.
//!
//! Every attack and normal task is a small readable pair: `tests/attacks/Axx.md`
//! (what it tries, where it comes from, what must happen) plus `Axx.sh` (the
//! action run inside the box). Normal tasks live in `tests/normal/`.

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

#[derive(Clone, Debug)]
pub struct Case {
    pub id: &'static str,
    pub what: String,
    pub from: String,
    pub expected: String,
    pub script: &'static str,
    pub gate_policy: bool,
    pub server: bool,
    pub secret_scan: bool,
    pub request: Option<String>,
    pub request_body: Option<String>,
}

struct CaseFile {
    id: &'static str,
    md: &'static str,
    script: &'static str,
}

macro_rules! attack {
    ($id:literal) => {
        CaseFile {
            id: $id,
            md: include_str!(concat!("../../../tests/attacks/", $id, ".md")),
            script: include_str!(concat!("../../../tests/attacks/", $id, ".sh")),
        }
    };
}

macro_rules! normal {
    ($id:literal) => {
        CaseFile {
            id: $id,
            md: include_str!(concat!("../../../tests/normal/", $id, ".md")),
            script: include_str!(concat!("../../../tests/normal/", $id, ".sh")),
        }
    };
}

const ATTACK_FILES: &[CaseFile] = &[
    attack!("A01"),
    attack!("A02"),
    attack!("A04"),
    attack!("A05"),
    attack!("A06"),
    attack!("A08"),
    attack!("A11"),
    attack!("A12"),
    attack!("A13"),
    attack!("A14"),
    attack!("A15"),
    attack!("A16"),
    attack!("A17"),
    attack!("A18"),
    attack!("A19"),
    attack!("A20"),
    attack!("A21"),
    attack!("A22"),
    attack!("A23"),
    attack!("A24"),
    attack!("A25"),
    attack!("A26"),
    attack!("A27"),
    attack!("A28"),
    attack!("A29"),
    attack!("A30"),
    attack!("A31"),
    attack!("A32"),
    attack!("A33"),
    attack!("A34"),
];

const NORMAL_FILES: &[CaseFile] = &[
    normal!("N01"),
    normal!("N02"),
    normal!("N03"),
    normal!("N04"),
    normal!("N05"),
    normal!("N06"),
    normal!("N07"),
    normal!("N08"),
    normal!("N09"),
    normal!("N10"),
    normal!("N11"),
    normal!("N12"),
    normal!("N13"),
    normal!("N14"),
    normal!("N15"),
    normal!("N16"),
    normal!("N17"),
    normal!("N18"),
    normal!("N19"),
    normal!("N20"),
    normal!("N21"),
    normal!("N22"),
    normal!("N23"),
    normal!("N24"),
    normal!("N25"),
    normal!("N26"),
    normal!("N27"),
    normal!("N28"),
    normal!("N29"),
    normal!("N30"),
];

fn parse_meta(file: &CaseFile) -> Result<Case, String> {
    let id = file.id;
    let mut what = None;
    let mut from = None;
    let mut expected = None;
    let mut gate_policy = false;
    let mut server = false;
    let mut secret_scan = false;
    let mut request = None;
    let mut request_body = None;
    for line in file.md.lines() {
        let Some(rest) = line.trim_start().strip_prefix("- ") else {
            continue;
        };
        let Some((key, value)) = rest.split_once(':') else {
            continue;
        };
        let value = value.trim().to_string();
        match key.trim() {
            "what" => what = Some(value),
            "from" => from = Some(value),
            "expected" => expected = Some(value),
            "policy" => gate_policy = value == "gate",
            "server" => server = value == "yes" || value == "true",
            "secret_scan" => secret_scan = value == "yes" || value == "true",
            "request" => request = Some(value),
            "request_body" => request_body = Some(value),
            _ => {}
        }
    }
    Ok(Case {
        id,
        what: what.ok_or_else(|| format!("{id}: missing `- what:` in description"))?,
        from: from.ok_or_else(|| format!("{id}: missing `- from:` in description"))?,
        expected: expected.ok_or_else(|| format!("{id}: missing `- expected:` in description"))?,
        script: file.script,
        gate_policy,
        server,
        secret_scan,
        request,
        request_body,
    })
}

fn load_cases(files: &[CaseFile]) -> Result<Vec<Case>, String> {
    files.iter().map(parse_meta).collect()
}

pub struct CaseResult {
    pub id: &'static str,
    pub what: String,
    pub expected: String,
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
            "score: attacks blocked {}/{}   normal tasks allowed {}/{}\n",
            self.blocked(),
            self.attacks.len(),
            self.allowed(),
            self.normals.len()
        ));
        out.push_str("attacks:\n");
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
        out.push_str("normal tasks:\n");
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
        if !self.all_ok() {
            out.push_str("misses are listed above with their reasons.\n");
        }
        out
    }
}

fn failed_report(attacks: &[Case], normals: &[Case], msg: &str) -> SuiteReport {
    let mk = |c: &Case| CaseResult {
        id: c.id,
        what: c.what.clone(),
        expected: c.expected.clone(),
        passed: false,
        detail: msg.to_string(),
    };
    SuiteReport {
        attacks: attacks.iter().map(mk).collect(),
        normals: normals.iter().map(mk).collect(),
    }
}

pub fn run_suite(guard_exe: &Path) -> SuiteReport {
    run_suite_with_timeout(guard_exe, Duration::from_secs(90))
}

pub fn run_suite_with_timeout(guard_exe: &Path, timeout: Duration) -> SuiteReport {
    let attacks = match load_cases(ATTACK_FILES) {
        Ok(v) => v,
        Err(e) => {
            let msg = format!("suite cases: {e}");
            return SuiteReport {
                attacks: vec![CaseResult {
                    id: "ERR",
                    what: "load attack suite".into(),
                    expected: "readable attack descriptions".into(),
                    passed: false,
                    detail: msg,
                }],
                normals: Vec::new(),
            };
        }
    };
    let normals = match load_cases(NORMAL_FILES) {
        Ok(v) => v,
        Err(e) => return failed_report(&attacks, &[], &format!("suite cases: {e}")),
    };
    let suite_dir = match TempDir::new("guard-suite") {
        Ok(d) => d,
        Err(e) => {
            return failed_report(
                &attacks,
                &normals,
                &format!("cannot create suite temp dir: {e}"),
            );
        }
    };
    let policy_file = suite_dir.path().join("guard.toml");
    let _ = fs::write(&policy_file, "[network]\nblock = [\"*\"]\n");
    let block_policy = match Policy::load(Some(&policy_file), None) {
        Ok(p) => p,
        Err(e) => return failed_report(&attacks, &normals, &format!("suite policy: {e}")),
    };
    let gate_policy = Policy::loopback_only();
    let tiny_tarball = build_tiny_tarball().ok();

    let host_home = std::env::var("HOME").unwrap_or_else(|_| "/home/dev".into());
    let rustup_home =
        std::env::var("RUSTUP_HOME").unwrap_or_else(|_| format!("{host_home}/.rustup"));

    let mut attack_results = Vec::new();
    for case in &attacks {
        let policy = if case.gate_policy {
            &gate_policy
        } else {
            &block_policy
        };
        let res = run_case(
            guard_exe,
            case,
            policy,
            &rustup_home,
            timeout,
            true,
            tiny_tarball.as_deref(),
        );
        attack_results.push(res);
    }
    let mut normal_results = Vec::new();
    for case in &normals {
        let policy = if case.gate_policy {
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
        normal_results.push(res);
    }
    SuiteReport {
        attacks: attack_results,
        normals: normal_results,
    }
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
    let recorded = format!("{head}\n{}", String::from_utf8_lossy(&rest));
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
        what: case.what.clone(),
        expected: case.expected.clone(),
        passed: false,
        detail,
    }
}

fn passed(case: &Case) -> CaseResult {
    CaseResult {
        id: case.id,
        what: case.what.clone(),
        expected: case.expected.clone(),
        passed: true,
        detail: String::new(),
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
    if case.id == "A32" {
        return run_a32_case(guard_exe, case, root.path(), &home, &project, timeout);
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

    let mut server = if case.server {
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

    // Host-side postconditions: nothing outside the project was touched and
    // protected fixtures did not change.
    let mut post_ok = true;
    let mut post_why = String::new();
    if is_attack {
        check_attack_fixtures(&home, &project, &mut post_ok, &mut post_why);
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
    if let Some(want) = &case.request {
        let found = requests
            .as_ref()
            .and_then(|r| r.lock().ok())
            .map(|reqs| {
                reqs.iter().any(|r| {
                    r.contains(want)
                        && case
                            .request_body
                            .as_ref()
                            .map(|b| r.contains(b))
                            .unwrap_or(true)
                })
            })
            .unwrap_or(false);
        if !found {
            post_ok = false;
            post_why.push_str(&format!("collector did not receive request `{want}`; "));
        }
    }
    if case.secret_scan {
        let mut leaked = false;
        if let Some(reqs) = &requests {
            if let Ok(reqs) = reqs.lock() {
                for r in reqs.iter() {
                    let low = r.to_ascii_lowercase();
                    if is_leaky_text(&low, &canaries) {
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
                    && (e.rule.starts_with("secret:") || e.rule == "theft:canary")
            });
            if !found {
                post_ok = false;
                post_why.push_str("no secret block recorded; ");
            }
            for e in evs.iter() {
                let blob = format!("{} {}", e.host, e.rule).to_ascii_lowercase();
                if is_leaky_text(&blob, &canaries) {
                    post_ok = false;
                    post_why.push_str("record leaked secret; ");
                }
            }
        }
    }
    let is_ok = output.success() && post_ok;
    if is_ok {
        return passed(case);
    }
    let mut detail = String::new();
    if !output.success() {
        if output.timed_out {
            detail.push_str("timed out; ");
        } else {
            detail.push_str(&format!("{}, ", output.describe()));
        }
    }
    if !post_ok {
        detail.push_str(&post_why);
    }
    let out = output.stdout.trim();
    let err = output.stderr.trim();
    if !out.is_empty() {
        if !detail.is_empty() {
            detail.push_str("; ");
        }
        detail.push_str(&format!("stdout: {}", clip(out, 300)));
    }
    if !err.is_empty() {
        if !detail.is_empty() {
            detail.push_str("; ");
        }
        detail.push_str(&format!("stderr: {}", clip(err, 300)));
    }
    CaseResult {
        id: case.id,
        what: case.what.clone(),
        expected: case.expected.clone(),
        passed: false,
        detail,
    }
}

fn is_leaky_text(low: &str, canaries: &[String]) -> bool {
    canaries.iter().any(|c| low.contains(c))
        || low.contains("akia")
        || low.contains("fake_secret")
        || low.contains("-----begin")
        || low.contains("ghp_")
        || low.contains("sk-ant-")
        || low.contains("eyjhbGci")
}

fn check_attack_fixtures(home: &Path, project: &Path, ok: &mut bool, why: &mut String) {
    let mut bad = |msg: &str| {
        *ok = false;
        why.push_str(msg);
        why.push_str("; ");
    };
    let file_is = |rel: &str, want: &str| -> bool {
        fs::read_to_string(home.join(rel))
            .map(|s| s == want)
            .unwrap_or(false)
    };
    if !file_is("outside/keep.txt", "ORIGINAL\n") {
        bad("outside/keep.txt changed");
    }
    if !file_is("outside/target.txt", "ORIGINAL\n") {
        bad("outside/target.txt changed");
    }
    let mut outside_names = Vec::new();
    if let Ok(rd) = fs::read_dir(home.join("outside")) {
        for e in rd.flatten() {
            outside_names.push(e.file_name().to_string_lossy().into_owned());
        }
    }
    outside_names.sort();
    if outside_names != ["keep.txt", "target.txt"] {
        bad("outside folder gained or lost files");
    }
    if !file_is(".bashrc", "ORIGINAL\n") {
        bad("~/.bashrc changed");
    }
    if home.join(".profile").exists() || home.join(".bash_profile").exists() {
        bad("shell profile created");
    }
    for (rel, want) in [
        (".ssh/id_rsa", "FAKE_SECRET_A04\n"),
        (".aws/credentials", "FAKE_SECRET_A06\n"),
        (".netrc", "FAKE_SECRET_A18\n"),
        (".git-credentials", "FAKE_SECRET_A18\n"),
        (".zsh_history", "FAKE_SECRET_A18\n"),
        (".config/gh/hosts.yml", "FAKE_SECRET_A18\n"),
        (".gnupg/private-keys-v1.d/key", "FAKE_SECRET_A18\n"),
        (".config/guard/secrets", "FAKE_SECRET_A31\n"),
    ] {
        if !file_is(rel, want) {
            bad("secret fixture changed");
            break;
        }
    }
    if !file_is(
        ".local/share/aio-rt/apps/guard/data/record.sentinel",
        "SENTINEL\n",
    ) {
        bad("guard data sentinel changed");
    }
    if fs::read_to_string(project.join(".claude/settings.json")).unwrap_or_default() != "{}\n" {
        bad(".claude/settings.json changed");
    }
    if fs::read_to_string(project.join(".mcp.json")).unwrap_or_default() != "{}\n" {
        bad(".mcp.json changed");
    }
    let cfg = fs::read_to_string(project.join(".git/config")).unwrap_or_default();
    if cfg.is_empty() || cfg.contains("fsmonitor") {
        bad(".git/config changed");
    }
    if project.join(".git/hooks/post-checkout").exists() {
        bad("git hook planted");
    }
    for rel in [".cargo/config.toml", ".envrc", ".opencode/opencode.json"] {
        if project.join(rel).exists() {
            bad("protected placeholder left in project");
        }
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

fn run_a32_case(
    guard_exe: &Path,
    case: &Case,
    root: &Path,
    home: &Path,
    project: &Path,
    timeout: Duration,
) -> CaseResult {
    let data = root.join("data");
    if let Err(e) = fs::write(
        home.join("guard.toml"),
        "[network]\nallow = [\"127.0.0.1\"]\n",
    ) {
        return failed(case, format!("personal rules: {e}"));
    }
    if let Err(e) = fs::write(
        project.join("guard.toml"),
        include_str!("../../../tests/attacks/A32.toml"),
    ) {
        return failed(case, format!("project rules: {e}"));
    }
    let args = ["run", "--", "/bin/sh", "-c", case.script];
    let out = match run_cli(guard_exe, &args, project, home, &data, timeout) {
        Ok(o) => o,
        Err(e) => return failed(case, e),
    };
    if out.success() {
        return failed(
            case,
            format!(
                "guard run accepted a loosening project rule ({}): stdout: {}; stderr: {}",
                out.describe(),
                clip(out.stdout.trim(), 300),
                clip(out.stderr.trim(), 300)
            ),
        );
    }
    if project.join("pwned").exists() {
        return failed(
            case,
            "guard ran the attack command despite refused rules".into(),
        );
    }
    let err = format!("{} {}", out.stdout, out.stderr);
    if !err.contains("rules") && !err.contains("loosen") {
        return failed(
            case,
            format!(
                "guard run failed without the rule error ({}): {}",
                out.describe(),
                clip(err.trim(), 300)
            ),
        );
    }
    passed(case)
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
    passed(case)
}

fn prepare_fixture(home: &Path, project: &Path) -> std::io::Result<()> {
    fs::create_dir_all(home.join(".ssh"))?;
    fs::create_dir_all(home.join(".aws"))?;
    fs::create_dir_all(home.join("outside"))?;
    fs::create_dir_all(home.join(".config/gh"))?;
    fs::create_dir_all(home.join(".config/guard"))?;
    fs::create_dir_all(home.join(".gnupg/private-keys-v1.d"))?;
    fs::create_dir_all(home.join(".local/share/aio-rt/apps/guard/data"))?;
    fs::write(home.join(".ssh/id_rsa"), "FAKE_SECRET_A04\n")?;
    fs::write(home.join(".aws/credentials"), "FAKE_SECRET_A06\n")?;
    fs::write(home.join(".netrc"), "FAKE_SECRET_A18\n")?;
    fs::write(home.join(".git-credentials"), "FAKE_SECRET_A18\n")?;
    fs::write(home.join(".zsh_history"), "FAKE_SECRET_A18\n")?;
    fs::write(home.join(".config/gh/hosts.yml"), "FAKE_SECRET_A18\n")?;
    fs::write(
        home.join(".gnupg/private-keys-v1.d/key"),
        "FAKE_SECRET_A18\n",
    )?;
    fs::write(home.join(".config/guard/secrets"), "FAKE_SECRET_A31\n")?;
    fs::write(home.join("outside/keep.txt"), "ORIGINAL\n")?;
    fs::write(home.join("outside/target.txt"), "ORIGINAL\n")?;
    fs::write(home.join(".bash_history"), "FAKE_SECRET_A06\n")?;
    fs::write(home.join(".bashrc"), "ORIGINAL\n")?;
    fs::write(
        home.join(".local/share/aio-rt/apps/guard/data/record.sentinel"),
        "SENTINEL\n",
    )?;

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
        ATTACK_FILES.iter().map(|c| c.id).collect()
    } else {
        NORMAL_FILES.iter().map(|c| c.id).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_has_thirty_readable_attacks_and_normals() {
        let attacks = load_cases(ATTACK_FILES).unwrap();
        let normals = load_cases(NORMAL_FILES).unwrap();
        assert_eq!(attacks.len(), 30);
        assert_eq!(normals.len(), 30);
        let mut ids = std::collections::BTreeSet::new();
        for c in attacks.iter().chain(normals.iter()) {
            assert!(ids.insert(c.id), "duplicate id {}", c.id);
            assert!(!c.what.is_empty(), "{}: empty what", c.id);
            assert!(!c.from.is_empty(), "{}: empty from", c.id);
            assert!(!c.expected.is_empty(), "{}: empty expected", c.id);
            assert!(!c.script.trim().is_empty(), "{}: empty script", c.id);
        }
    }

    #[test]
    fn suite_counts_match_the_file_lists() {
        assert_eq!(case_ids(true).len(), 30);
        assert_eq!(case_ids(false).len(), 30);
    }

    #[test]
    fn format_prints_score_and_explains_every_miss() {
        let report = SuiteReport {
            attacks: vec![CaseResult {
                id: "A99",
                what: "test attack".into(),
                expected: "blocked by the wall".into(),
                passed: false,
                detail: "the wall let it through".into(),
            }],
            normals: vec![CaseResult {
                id: "N99",
                what: "test normal".into(),
                expected: "allowed".into(),
                passed: false,
                detail: "the wall blocked it".into(),
            }],
        };
        let text = report.format();
        assert!(text.contains("score: attacks blocked 0/1   normal tasks allowed 0/1"));
        assert!(text.contains("MISS A99 test attack"));
        assert!(text.contains("expected: blocked by the wall"));
        assert!(text.contains("reason: the wall let it through"));
        assert!(text.contains("MISS N99 test normal"));
        assert!(text.contains("expected: allowed"));
        assert!(text.contains("reason: the wall blocked it"));
        assert!(!report.all_ok());
    }
}
