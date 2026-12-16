//! guard: `guard run -- <agent>`, `guard undo`, `guard history`, `guard restore`, `guard secret ...`, `guard log [--json]`, `guard test [--box]`.

use aio::Door;
use guard_core::attacks;
use guard_core::policy::Policy;
use guard_core::run::{self, Recorder, RunOptions};
use std::process::ExitCode;

const USAGE: &str = "\
usage:
  guard run -- <agent> [args…]   run an agent inside the box
  guard undo                     restore the project before the last change
  guard history                  show the snapshot timeline
  guard restore <time|id>        restore the project before a snapshot moment
  guard secret add <name>        store a secret (read from stdin, encrypted)
  guard secret list              list secret names
  guard secret remove <name>     forget a stored secret
  guard test [--box]             run the box attacks and normal tasks
  guard log [--json]             show the record and verify its chain
  guard --help | --version
";

struct AioRecorder {
    src: aio::Source<guard::Session>,
}

impl Recorder for AioRecorder {
    fn start(&mut self, agent: &str, project: &str) -> Result<(), String> {
        self.src
            .call("start", aio::serde_json::json!([agent, project]))
            .map(|_| ())
            .map_err(|e| e.why)
    }

    fn connect(&mut self, host: &str, verdict: &str, rule: &str) -> Result<(), String> {
        self.src
            .call("connect", aio::serde_json::json!([host, verdict, rule]))
            .map(|_| ())
            .map_err(|e| e.why)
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
            .map_err(|e| e.why)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // Hidden in-box helper: must work with no aio state, inside the box.
    if args.first().map(String::as_str) == Some("__relay") {
        let code = guard_core::relay::run(&args[1..]);
        return ExitCode::from(code.clamp(0, 255) as u8);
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

fn cli(
    cfg: &aio::config::Config,
    dirs: &aio::paths::AppDirs,
    args: &[String],
) -> Result<(String, u8), (u8, String)> {
    match args.first().map(String::as_str) {
        Some("run") => cmd_run(cfg, dirs, args),
        Some("undo") => cmd_undo(cfg, dirs, &args[1..]),
        Some("history") => cmd_history(dirs, &args[1..]),
        Some("restore") => cmd_restore(cfg, dirs, &args[1..]),
        Some("secret") => cmd_secret(&args[1..]),
        Some("log") => cmd_log(cfg, dirs, &args[1..]),
        Some("test") => cmd_test(&args[1..]),
        Some("--help") | Some("-h") | Some("help") | None => Ok((USAGE.trim_end().into(), 0)),
        Some("--version") | Some("-V") => Ok((format!("guard {}", aio::app_version!()), 0)),
        Some(other) => Err((2, format!("guard: unknown command `{other}`\n{USAGE}"))),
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
    let mut rec = AioRecorder { src };

    let exe =
        std::env::current_exe().map_err(|e| (1, format!("guard: cannot find own binary: {e}")))?;
    let opts = RunOptions {
        home,
        project,
        agent: rest.to_vec(),
        snapshot_root: Some(dirs.data.join("snapshots")),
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
    let (text, ok) = guard::log_report(&entries, json);
    Ok((text, if ok { 0 } else { 1 }))
}

fn cmd_test(args: &[String]) -> Result<(String, u8), (u8, String)> {
    let box_only = args.is_empty() || args == ["--box"];
    if !box_only {
        return Err((
            2,
            "guard test: only the deterministic box suite is available now (MCP check comes with step 6)\nusage: guard test [--box]".into(),
        ));
    }
    let exe =
        std::env::current_exe().map_err(|e| (1, format!("guard: cannot find own binary: {e}")))?;
    let report = attacks::run_suite(&exe);
    let ok = report.all_ok();
    Ok((report.format(), if ok { 0 } else { 1 }))
}
