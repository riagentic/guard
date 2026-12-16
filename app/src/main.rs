//! guard: `guard run -- <agent>`, `guard undo`, `guard history`, `guard restore`, `guard secret ...`, `guard log [--json]`, `guard test [--box]`, `guard window`.

use aio::Door;
use guard_core::attacks;
use guard_core::policy::Policy;
use guard_core::run::{self, Recorder, RunOptions};
use std::process::ExitCode;

mod window;

const USAGE: &str = "\
usage:
  guard run -- <agent> [args…]   run an agent inside the box
  guard window                   open the desktop window and tray (record, snapshots, network, questions)
  guard agent [--url URL] [--model NAME] [--max-steps N] <task…>
                                 run the small built-in agent for a local model
  guard undo                     restore the project before the last change
  guard history                  show the snapshot timeline
  guard restore <time|id>        restore the project before a snapshot moment
  guard secret add <name>        store a secret (read from stdin, encrypted)
  guard secret list              list secret names
  guard secret remove <name>     forget a stored secret
  guard test [--box]             run the box attacks and normal tasks
  guard test --mcp <server> [args…]  check an MCP server for hidden orders, broad asks or changes
  guard packs [show <name>]      list built-in rule packs or show one pack's rules
  guard log [--json]             show the record and verify its chain
  guard --help | --version
";

struct AioRecorder {
    src: aio::Source<guard::Session>,
    timeline: std::path::PathBuf,
}

impl AioRecorder {
    fn new(src: aio::Source<guard::Session>, dirs: &aio::paths::AppDirs) -> Self {
        Self {
            src,
            timeline: dirs.data.join(window::TIMELINE_NAME),
        }
    }

    fn export(&self) {
        window::export_from(&self.src, &self.timeline);
    }
}

impl Recorder for AioRecorder {
    fn start(&mut self, agent: &str, project: &str) -> Result<(), String> {
        self.src
            .call("start", aio::serde_json::json!([agent, project]))
            .map(|_| ())
            .map_err(|e| e.why)?;
        self.export();
        Ok(())
    }

    fn connect(&mut self, host: &str, verdict: &str, rule: &str) -> Result<(), String> {
        self.src
            .call("connect", aio::serde_json::json!([host, verdict, rule]))
            .map(|_| ())
            .map_err(|e| e.why)?;
        self.export();
        Ok(())
    }

    fn decide(
        &mut self,
        action: &str,
        verdict: &str,
        rule: &str,
        detail: &str,
    ) -> Result<(), String> {
        self.src
            .call(
                "decide",
                aio::serde_json::json!([action, verdict, rule, detail]),
            )
            .map(|_| ())
            .map_err(|e| e.why)?;
        self.export();
        Ok(())
    }

    fn finish(
        &mut self,
        code: i32,
        changed_files: &[String],
        snapshot: &str,
    ) -> Result<(), String> {
        self.src
            .call(
                "finish",
                aio::serde_json::json!([code, changed_files, snapshot]),
            )
            .map(|_| ())
            .map_err(|e| e.why)?;
        self.export();
        Ok(())
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // Hidden in-box helper: must work with no aio state, inside the box.
    if args.first().map(String::as_str) == Some("__relay") {
        let code = guard_core::relay::run(&args[1..]);
        return ExitCode::from(code.clamp(0, 255) as u8);
    }
    if args.first().map(String::as_str) == Some("__agent") {
        let code = guard_core::agent::run_cli(&args[1..]);
        return ExitCode::from(code.clamp(0, 255) as u8);
    }

    // The window runs under its own aio-rs data root so CLI sessions on the
    // main record and the window can run at the same time. Re-exec with
    // isolated data and the main data root handed over in the environment.
    if args.first().map(String::as_str) == Some("window")
        && std::env::var_os("GUARD_WINDOW_CHILD").is_none()
    {
        return enter_window(&args);
    }

    let go = || -> std::io::Result<Result<(String, u8), (u8, String)>> {
        let cfg = aio::config!();
        let Start::Run(dirs) = aio_shell::start(&cfg, aio::app_version!())? else {
            return Ok(Ok((String::new(), 0)));
        };
        let out = cli(&cfg, &dirs, &args);
        aio::shutdown(std::time::Duration::from_secs(5));
        Ok(out)
    };
    match go() {
        Ok(Ok((out, code))) => {
            if !out.is_empty() {
                println!("{out}");
            }
            ExitCode::from(code)
        }
        Ok(Err((code, why))) => {
            if !why.is_empty() {
                eprintln!("{why}");
            }
            ExitCode::from(code)
        }
        Err(e) => {
            eprintln!("guard: {e}");
            ExitCode::FAILURE
        }
    }
}

use aio_shell::Start;

fn enter_window(args: &[String]) -> ExitCode {
    if args.len() != 1 {
        eprintln!("guard window: no extra arguments\nusage: guard window");
        return ExitCode::from(2);
    }
    let cfg = aio::config!();
    let ask = match aio::paths::Ask::parse(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("guard window: {e}");
            return ExitCode::from(2);
        }
    };
    let plan = match aio::paths::plan_app(&cfg, &ask) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("guard window: {e}");
            return ExitCode::FAILURE;
        }
    };
    let main_data = plan.data.clone();
    let main_root = main_data
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| main_data.clone());
    let window_root = main_data.join("window");
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("guard window: cannot find own binary: {e}");
            return ExitCode::FAILURE;
        }
    };
    use std::os::unix::process::CommandExt;
    let err = std::process::Command::new(exe)
        .args(args)
        .env("AIORT_DATA", &window_root)
        .env("GUARD_WINDOW_CHILD", "1")
        .env("GUARD_MAIN_DATA", &main_data)
        .env("GUARD_MAIN_ROOT", &main_root)
        .exec();
    eprintln!("guard window: cannot start window process: {err}");
    ExitCode::FAILURE
}

fn cli(
    cfg: &aio::config::Config,
    dirs: &aio::paths::AppDirs,
    args: &[String],
) -> Result<(String, u8), (u8, String)> {
    match args.first().map(String::as_str) {
        Some("run") => cmd_run(cfg, dirs, args),
        Some("agent") => cmd_agent(cfg, dirs, args),
        Some("window") => cmd_window(cfg, dirs, args),
        Some("undo") => cmd_undo(cfg, dirs, &args[1..]),
        Some("history") => cmd_history(dirs, &args[1..]),
        Some("restore") => cmd_restore(cfg, dirs, &args[1..]),
        Some("secret") => cmd_secret(&args[1..]),
        Some("log") => cmd_log(cfg, dirs, &args[1..]),
        Some("test") => cmd_test(dirs, &args[1..]),
        Some("packs") => cmd_packs(&args[1..]),
        Some("--help") | Some("-h") | Some("help") | None => Ok((USAGE.trim_end().into(), 0)),
        Some("--version") | Some("-V") => Ok((format!("guard {}", aio::app_version!()), 0)),
        Some(other) => Err((2, format!("guard: unknown command `{other}`\n{USAGE}"))),
    }
}

fn approver_for(
    policy: &Policy,
    dirs: &aio::paths::AppDirs,
) -> Result<std::sync::Arc<dyn guard_core::approval::Approver>, (u8, String)> {
    if let Some(listen) = policy.phone_listen() {
        let phone = guard_core::phone::PhoneApprover::start(listen)
            .map_err(|e| (1, format!("guard: phone approvals (fail closed): {e}")))?;
        eprintln!("{}", phone.banner());
        Ok(std::sync::Arc::new(phone))
    } else {
        Ok(std::sync::Arc::new(
            guard_core::approval::AutoApprover::with_window_socket(
                dirs.data.join(window::SOCKET_NAME),
            ),
        ))
    }
}

fn cmd_window(
    cfg: &aio::config::Config,
    dirs: &aio::paths::AppDirs,
    args: &[String],
) -> Result<(String, u8), (u8, String)> {
    if args.len() != 1 {
        return Err((
            2,
            "guard window: no extra arguments\nusage: guard window".into(),
        ));
    }
    let main_data = std::env::var_os("GUARD_MAIN_DATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| dirs.data.clone());
    let main_root = std::env::var_os("GUARD_MAIN_ROOT")
        .map(std::path::PathBuf::from)
        .or_else(|| main_data.parent().map(std::path::Path::to_path_buf))
        .unwrap_or_else(|| main_data.clone());
    let project =
        std::env::current_dir().map_err(|e| (1, format!("guard window: current folder: {e}")))?;
    window::run(cfg, dirs, main_data, main_root, project)
        .map_err(|e| (1, format!("guard window: {e}")))?;
    Ok((String::new(), 0))
}

fn cmd_agent(
    cfg: &aio::config::Config,
    dirs: &aio::paths::AppDirs,
    args: &[String],
) -> Result<(String, u8), (u8, String)> {
    let parsed =
        guard_core::agent::parse_args(&args[1..]).map_err(|e| (2, format!("guard agent: {e}")))?;
    let host =
        guard_core::agent::url_host(&parsed.url).map_err(|e| (2, format!("guard agent: {e}")))?;
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .ok_or_else(|| (1, "guard: HOME is not set (fail closed)".into()))?;
    let project =
        std::env::current_dir().map_err(|e| (1, format!("guard: current folder: {e}")))?;
    let policy = Policy::load_standard(&home, &project)
        .map_err(|e| (1, format!("guard: rules: {e} (fail closed)")))?;
    let decision = policy.decide_network(&host);
    if decision.verdict == guard_core::policy::Verdict::Block {
        return Err((
            1,
            format!(
                "guard agent: the rules block the model server {host} ({})\n  allow it in your personal ~/guard.toml with:\n  [network]\n  allow = [\"{host}\"]\n  or enable private mode for local model servers: [private] enabled = true",
                decision.rule
            ),
        ));
    }
    let src = aio::Source::<guard::Session>::for_app(cfg, dirs).map_err(|e| {
        (
            1,
            format!("guard: cannot open the record (fail closed): {e}"),
        )
    })?;
    let mut rec = AioRecorder::new(src, dirs);
    let exe =
        std::env::current_exe().map_err(|e| (1, format!("guard: cannot find own binary: {e}")))?;
    let agent = vec![
        exe.to_string_lossy().into_owned(),
        "__agent".into(),
        "--url".into(),
        parsed.url.clone(),
        "--model".into(),
        parsed.model.clone(),
        "--max-steps".into(),
        parsed.max_steps.to_string(),
        "--".into(),
        parsed.task.clone(),
    ];
    let approver = approver_for(&policy, dirs)?;
    let opts = RunOptions {
        home,
        project,
        agent,
        snapshot_root: Some(dirs.data.join("snapshots")),
        approvals_root: Some(dirs.data.join("approvals")),
        approver,
        trusted_hosts: vec![host],
    };
    match run::execute(&exe, &opts, &policy, &mut rec) {
        Ok(res) => {
            let code = if res.code == 0 {
                0
            } else {
                res.code.clamp(1, 255) as u8
            };
            Ok((String::new(), code))
        }
        Err(e) => Err((1, e)),
    }
}

fn cmd_run(
    cfg: &aio::config::Config,
    dirs: &aio::paths::AppDirs,
    args: &[String],
) -> Result<(String, u8), (u8, String)> {
    let mut rest = &args[1..];
    if rest.first().map(String::as_str) == Some("--") {
        rest = &rest[1..];
    }
    if rest.is_empty() {
        return Err((
            2,
            "guard run: an agent command is required\nusage: guard run -- <agent> [args…]".into(),
        ));
    }
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .ok_or_else(|| (1, "guard: HOME is not set (fail closed)".into()))?;
    let project =
        std::env::current_dir().map_err(|e| (1, format!("guard: current folder: {e}")))?;
    let policy = Policy::load_standard(&home, &project)
        .map_err(|e| (1, format!("guard: rules: {e} (fail closed)")))?;

    let src = aio::Source::<guard::Session>::for_app(cfg, dirs).map_err(|e| {
        (
            1,
            format!("guard: cannot open the record (fail closed): {e}"),
        )
    })?;
    let mut rec = AioRecorder::new(src, dirs);

    let exe =
        std::env::current_exe().map_err(|e| (1, format!("guard: cannot find own binary: {e}")))?;
    let approver = approver_for(&policy, dirs)?;
    let opts = RunOptions {
        home,
        project,
        agent: rest.to_vec(),
        snapshot_root: Some(dirs.data.join("snapshots")),
        approvals_root: Some(dirs.data.join("approvals")),
        approver,
        trusted_hosts: Vec::new(),
    };
    match run::execute(&exe, &opts, &policy, &mut rec) {
        Ok(res) => {
            let code = if res.code == 0 {
                0
            } else {
                res.code.clamp(1, 255) as u8
            };
            Ok((String::new(), code))
        }
        Err(e) => Err((1, e)),
    }
}

fn current_project() -> Result<std::path::PathBuf, (u8, String)> {
    std::env::current_dir().map_err(|e| (1, format!("guard: current folder: {e}")))
}

fn cmd_undo(
    cfg: &aio::config::Config,
    dirs: &aio::paths::AppDirs,
    args: &[String],
) -> Result<(String, u8), (u8, String)> {
    if let Some(a) = args.first() {
        return Err((2, format!("guard undo: unknown argument `{a}`")));
    }
    let project = current_project()?;
    let root = dirs.data.join("snapshots");
    let src = aio::Source::<guard::Session>::for_app(cfg, dirs)
        .map_err(|e| (1, format!("guard: cannot open the record: {e}")))?;
    let report = guard_core::snapshot::undo(&root, &project).map_err(|e| (1, e))?;
    src.call(
        "undo",
        aio::serde_json::json!([report.step_id, report.changes]),
    )
    .map_err(|e| (1, format!("guard: cannot record undo: {}", e.why)))?;
    window::export_from(&src, &dirs.data.join(window::TIMELINE_NAME));
    Ok((report.summary(), 0))
}

fn cmd_restore(
    cfg: &aio::config::Config,
    dirs: &aio::paths::AppDirs,
    args: &[String],
) -> Result<(String, u8), (u8, String)> {
    let query = match args {
        [q] => q,
        [] => {
            return Err((
                2,
                "guard restore: a snapshot id or time is required\nusage: guard restore <time|id>"
                    .into(),
            ));
        }
        _ => return Err((2, "guard restore: use one snapshot id or time".into())),
    };
    let project = current_project()?;
    let root = dirs.data.join("snapshots");
    let src = aio::Source::<guard::Session>::for_app(cfg, dirs)
        .map_err(|e| (1, format!("guard: cannot open the record: {e}")))?;
    let report = guard_core::snapshot::restore(&root, &project, query).map_err(|e| (1, e))?;
    src.call(
        "restore",
        aio::serde_json::json!([report.step_id, report.changes]),
    )
    .map_err(|e| (1, format!("guard: cannot record restore: {}", e.why)))?;
    window::export_from(&src, &dirs.data.join(window::TIMELINE_NAME));
    Ok((report.summary(), 0))
}

fn cmd_history(dirs: &aio::paths::AppDirs, args: &[String]) -> Result<(String, u8), (u8, String)> {
    match args.first() {
        None => {}
        Some(a) => return Err((2, format!("guard history: unknown argument `{a}`"))),
    }
    let project = current_project()?;
    let root = dirs.data.join("snapshots");
    let text = guard_core::snapshot::history(&root, &project).map_err(|e| (1, e))?;
    Ok((text, 0))
}

fn cmd_secret(args: &[String]) -> Result<(String, u8), (u8, String)> {
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .ok_or_else(|| (1, "guard: HOME is not set (fail closed)".into()))?;
    let store = guard_core::secrets::SecretStore::new(&home);
    match args.first().map(String::as_str) {
        Some("add") => {
            let [_, name] = args else {
                return Err((
                    2,
                    "guard secret add: one secret name is required\nusage: guard secret add <name>"
                        .into(),
                ));
            };
            if !guard_core::secrets::valid_name(name) {
                return Err((
                    2,
                    "guard secret add: name must be 1-64 letters, digits or underscores".into(),
                ));
            }
            let value = read_secret_value(name)?;
            store
                .add(name, &value)
                .map_err(|e| (1, format!("guard secret add: {e}")))?;
            Ok((
                format!(
                    "stored secret {name} (encrypted at {})\nuse it inside the box as GUARD_SECRET_{name}; list its servers in [secrets.{name}] for = [...] in guard.toml",
                    store.path().display()
                ),
                0,
            ))
        }
        Some("list") => {
            if args.len() != 1 {
                return Err((2, "guard secret list: no extra arguments".into()));
            }
            let names = store
                .names()
                .map_err(|e| (1, format!("guard secret list: {e}")))?;
            if names.is_empty() {
                Ok(("no secrets stored".into(), 0))
            } else {
                Ok((names.join("\n"), 0))
            }
        }
        Some("remove") => {
            let [_, name] = args else {
                return Err((
                    2,
                    "guard secret remove: one secret name is required\nusage: guard secret remove <name>".into(),
                ));
            };
            let existed = store
                .remove(name)
                .map_err(|e| (1, format!("guard secret remove: {e}")))?;
            if existed {
                Ok((format!("removed secret {name}"), 0))
            } else {
                Err((1, format!("guard secret remove: no secret named {name}")))
            }
        }
        _ => Err((
            2,
            "usage: guard secret add <name> | list | remove <name>".into(),
        )),
    }
}

fn read_secret_value(name: &str) -> Result<String, (u8, String)> {
    use std::io::{IsTerminal, Read, Write};
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprint!("guard: enter secret for {name} (input hidden): ");
        let _ = std::io::stderr().flush();
        let restore = EchoOff::disable();
        let mut line = String::new();
        let res = stdin.read_line(&mut line);
        drop(restore);
        eprintln!();
        res.map_err(|e| (1, format!("guard secret add: cannot read secret: {e}")))?;
        let value = line.trim_end_matches(['\n', '\r']).to_string();
        if value.is_empty() {
            return Err((1, "guard secret add: empty secret".into()));
        }
        Ok(value)
    } else {
        let mut value = String::new();
        stdin
            .lock()
            .read_to_string(&mut value)
            .map_err(|e| (1, format!("guard secret add: cannot read secret: {e}")))?;
        let value = value.trim_end_matches(['\n', '\r']).to_string();
        if value.is_empty() {
            return Err((1, "guard secret add: empty secret".into()));
        }
        Ok(value)
    }
}

/// Restores terminal echo when dropped.
struct EchoOff {
    original: libc::termios,
}

impl EchoOff {
    fn disable() -> Option<Self> {
        unsafe {
            let mut term: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut term) != 0 {
                return None;
            }
            let original = term;
            term.c_lflag &= !libc::ECHO;
            if libc::tcsetattr(0, libc::TCSANOW, &term) != 0 {
                return None;
            }
            Some(Self { original })
        }
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::tcsetattr(0, libc::TCSANOW, &self.original);
        }
    }
}

fn cmd_log(
    cfg: &aio::config::Config,
    dirs: &aio::paths::AppDirs,
    args: &[String],
) -> Result<(String, u8), (u8, String)> {
    let mut json = false;
    for a in args {
        match a.as_str() {
            "--json" => json = true,
            other => return Err((2, format!("guard log: unknown argument `{other}`"))),
        }
    }
    let src = aio::Source::<guard::Session>::for_app(cfg, dirs)
        .map_err(|e| (1, format!("guard: cannot open the record: {e}")))?;
    let entries = src.read(|s| s.entries.clone());
    window::write_timeline(&dirs.data.join(window::TIMELINE_NAME), &entries);
    let (text, ok) = guard::log_report(&entries, json);
    Ok((text, if ok { 0 } else { 1 }))
}

fn cmd_packs(args: &[String]) -> Result<(String, u8), (u8, String)> {
    use guard_core::policy::{PACKS, builtin_pack};
    match args {
        [] => {
            let mut out = String::new();
            for p in PACKS {
                out.push_str(&format!("{:<8} {}\n", p.name, p.about));
            }
            out.push_str(
                "\nselect with packs = [\"name\"] in guard.toml\npersonal pack files: ~/.config/guard/packs/<name>.toml\nproject pack files:  .guard/packs/<name>.toml\n",
            );
            Ok((out.trim_end().into(), 0))
        }
        [show, name] if show == "show" => {
            let p = builtin_pack(name)
                .ok_or_else(|| (1, format!("guard packs show: no built-in pack `{name}`")))?;
            Ok((
                format!("{} — {}\n\n{}", p.name, p.about, p.toml.trim_end()),
                0,
            ))
        }
        _ => Err((2, "usage: guard packs | guard packs show <name>".into())),
    }
}

fn cmd_test(dirs: &aio::paths::AppDirs, args: &[String]) -> Result<(String, u8), (u8, String)> {
    if args.is_empty() || args == ["--box"] {
        let exe = std::env::current_exe()
            .map_err(|e| (1, format!("guard: cannot find own binary: {e}")))?;
        let report = attacks::run_suite(&exe);
        let ok = report.all_ok();
        return Ok((report.format(), if ok { 0 } else { 1 }));
    }
    if args.first().map(String::as_str) == Some("--mcp") {
        let mut rest = &args[1..];
        if rest.first().map(String::as_str) == Some("--") {
            rest = &rest[1..];
        }
        if rest.is_empty() {
            return Err((
                2,
                "guard test --mcp: a server command or .mcp.json server name is required\nusage: guard test --mcp <server> [args…]".into(),
            ));
        }
        let (command, command_args) = resolve_mcp_server(rest)?;
        let pins = dirs.data.join("mcp_pins.json");
        let report = run_sandboxed_mcp(dirs, &command, &command_args, &pins)?;
        return Ok((report.format(), if report.ok { 0 } else { 1 }));
    }
    Err((
        2,
        "guard test: use --box for the deterministic box suite or --mcp <server> for an MCP check\nusage: guard test [--box] | guard test --mcp <server> [args…]".into(),
    ))
}

/// Run an untrusted MCP server inside guard's box (clean environment, empty
/// network, hidden secrets, read-only project) while checking its tools.
fn run_sandboxed_mcp(
    dirs: &aio::paths::AppDirs,
    command: &str,
    args: &[String],
    pins: &std::path::Path,
) -> Result<guard_core::mcp::McpReport, (u8, String)> {
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .ok_or_else(|| (1, "guard test --mcp: HOME is not set (fail closed)".into()))?;
    let home = std::fs::canonicalize(&home)
        .map_err(|e| (1, format!("guard test --mcp: home {}: {e}", home.display())))?;
    let project = std::env::current_dir()
        .map_err(|e| (1, format!("guard test --mcp: current folder: {e}")))?;
    let project = std::fs::canonicalize(&project)
        .map_err(|e| (1, format!("guard test --mcp: project: {e}")))?;
    let tmp = guard_core::util::TempDir::new("guard-mcp-box")
        .map_err(|e| (1, format!("guard test --mcp: temp dir: {e}")))?;
    let socket_dir = tmp.path().join("socket");
    let empty_dir = tmp.path().join("empty");
    let canary_dir = tmp.path().join("canaries");
    std::fs::create_dir_all(&socket_dir)
        .and_then(|_| std::fs::create_dir_all(&empty_dir))
        .map_err(|e| (1, format!("guard test --mcp: temp dirs: {e}")))?;
    let canary = guard_core::canary::generate()
        .map_err(|e| (1, format!("guard test --mcp: canary: {e}")))?;
    let policy = Policy::default().with_read_only_project();
    let plan = guard_core::boxargs::plan(
        &policy,
        &home,
        &project,
        None,
        &guard_core::boxargs::BoxDirs {
            socket_dir: &socket_dir,
            empty_dir: &empty_dir,
            canary_dir: &canary_dir,
        },
        &[canary],
    )
    .map_err(|e| (1, format!("guard test --mcp: box plan (fail closed): {e}")))?;
    let mut full = vec![command.to_string()];
    full.extend(args.iter().cloned());
    let argv = guard_core::boxargs::argv(&plan, &full);
    let _ = dirs;
    let mut cmd = std::process::Command::new("bwrap");
    cmd.args(&argv);
    let report = guard_core::mcp::check_server_with_command(
        cmd,
        command,
        args,
        Some(pins),
        std::time::Duration::from_secs(15),
    );
    guard_core::boxargs::cleanup_placeholders(&plan.placeholders);
    Ok(report)
}

/// Resolve `guard test --mcp <name>` from the project's `.mcp.json` when the
/// single argument names a configured server; otherwise run the given command.
fn resolve_mcp_server(rest: &[String]) -> Result<(String, Vec<String>), (u8, String)> {
    if rest.len() == 1
        && let Ok(cwd) = std::env::current_dir()
        && let Ok(text) = std::fs::read_to_string(cwd.join(".mcp.json"))
        && let Ok(cfg) = aio::serde_json::from_str::<aio::serde_json::Value>(&text)
        && let Some(server) = cfg.get("mcpServers").and_then(|v| v.get(&rest[0]))
        && let Some(command) = server.get("command").and_then(|v| v.as_str())
    {
        let args = server
            .get("args")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        return Ok((command.to_string(), args));
    }
    let command = rest[0].clone();
    let args = rest[1..].to_vec();
    Ok((command, args))
}
