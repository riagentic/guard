//! Rules + paths -> the exact bubblewrap arguments (and the list of writable
//! directories for Landlock, and placeholder paths to clean up).

#[cfg(target_os = "linux")]
use crate::canary;
#[cfg(target_os = "linux")]
use crate::policy::Policy;
#[cfg(target_os = "linux")]
use crate::secret_paths;
#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Temporary host folders a box plan mounts from.
#[derive(Clone, Debug)]
pub struct BoxDirs<'a> {
    /// Mounted read-only at `/run/guard`; holds the proxy Unix socket.
    pub socket_dir: &'a Path,
    /// Existing empty folder used to mask missing protected paths.
    pub empty_dir: &'a Path,
    /// Host folder where fake canary files are written for secret mounts.
    pub canary_dir: &'a Path,
}

#[cfg(target_os = "macos")]
pub use crate::macbox::plan;

#[derive(Clone, Debug)]
pub struct BoxPlan {
    /// bubblewrap arguments, everything before the command (no `--`).
    pub args: Vec<String>,
    /// Paths Landlock allows writes to (inside the box paths, same absolute).
    pub writable_dirs: Vec<PathBuf>,
    /// Host paths that did not exist before and that bwrap itself creates as
    /// mountpoints; removed after the box exits if still empty.
    pub placeholders: Vec<PathBuf>,
    pub home: PathBuf,
    pub project: PathBuf,
    pub agent: Option<String>,
    /// Clean box environment (macOS passes it through `env -i`; Linux puts
    /// its whitelist into bwrap `--setenv` arguments).
    pub env: Vec<(String, String)>,
    /// Sandbox profile file (macOS `sandbox-exec -f`); unused on Linux.
    pub profile_file: Option<PathBuf>,
    /// Loopback proxy port reachable from the box (macOS); `None` = no network.
    pub proxy_port: Option<u16>,
    /// CA bundle file inside the box (macOS), added to the box environment.
    pub ca_file: Option<PathBuf>,
}

/// Add an environment variable to the box on any platform.
pub fn set_env(plan: &mut BoxPlan, key: &str, value: &str) {
    #[cfg(target_os = "linux")]
    {
        plan.args.push("--setenv".into());
        plan.args.push(key.into());
        plan.args.push(value.into());
    }
    plan.env.push((key.into(), value.into()));
}

/// A ready-to-spawn boxed command for the current platform.
pub fn spawn_command(plan: &BoxPlan, command: &[String]) -> std::process::Command {
    #[cfg(target_os = "linux")]
    {
        let mut cmd = std::process::Command::new("bwrap");
        cmd.args(argv(plan, command));
        cmd
    }
    #[cfg(target_os = "macos")]
    {
        crate::macbox::spawn_command(plan, command)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (plan, command);
        std::process::Command::new("false")
    }
}

/// Let a boxed command reach the host proxy. Linux forwards inside the box
/// relay (nothing to do here); macOS starts a host loopback listener on a
/// random port and allows only that port in the sandbox profile.
#[cfg(target_os = "macos")]
pub fn attach_proxy(
    plan: &mut BoxPlan,
    socket_path: &Path,
) -> std::io::Result<Option<crate::proxy::TcpForward>> {
    let forward = crate::proxy::forward_tcp(socket_path)?;
    plan.proxy_port = Some(forward.port);
    plan.ca_file = Some(socket_path.with_file_name("ca.pem"));
    if let Some(path) = &plan.profile_file {
        let base = std::fs::read_to_string(path)?;
        let rules = format!(
            "(allow network-outbound (remote tcp \"localhost:{}\"))\n",
            forward.port
        );
        std::fs::write(path, format!("{base}{rules}"))?;
    }
    Ok(Some(forward))
}

#[cfg(not(target_os = "macos"))]
pub fn attach_proxy(
    _plan: &mut BoxPlan,
    _socket_path: &Path,
) -> std::io::Result<Option<crate::proxy::TcpForward>> {
    Ok(None)
}

pub fn argv(plan: &BoxPlan, command: &[String]) -> Vec<String> {
    let mut v = plan.args.clone();
    v.push("--".into());
    v.extend(command.iter().cloned());
    v
}

/// Build the mount plan. Hidden secret paths are replaced inside the box by
/// read-only decoy files containing the session canary token.
#[cfg(target_os = "linux")]
pub fn plan(
    policy: &Policy,
    home: &Path,
    project: &Path,
    agent: Option<&str>,
    dirs: &BoxDirs,
    canaries: &[String],
) -> Result<BoxPlan, String> {
    let home = absolute(home)?;
    let project = absolute(project)?;
    let socket_dir = absolute(dirs.socket_dir)?;
    let empty_dir = absolute(dirs.empty_dir)?;
    let canary_dir = absolute(dirs.canary_dir)?;
    if !project.is_dir() {
        return Err(format!("project folder not found: {}", project.display()));
    }
    if !socket_dir.is_dir() {
        return Err(format!("socket folder not found: {}", socket_dir.display()));
    }
    if !empty_dir.is_dir() {
        return Err(format!(
            "empty mask folder not found: {}",
            empty_dir.display()
        ));
    }
    // An empty regular file used to mask secret files and missing protected
    // files. (/dev/null bind-mounted outside /dev is not readable inside an
    // unprivileged user namespace on this kernel; an empty file is.)
    let empty_file = empty_dir.join("empty");
    if !empty_file.exists() {
        fs::write(&empty_file, b"").map_err(|e| format!("{}: {e}", empty_file.display()))?;
    }
    let empty_file_s = empty_file.to_string_lossy().into_owned();

    let mut args: Vec<String> = Vec::new();
    let push = |args: &mut Vec<String>, s: &str| args.push(s.to_string());
    let add = |args: &mut Vec<String>, items: &[String]| args.extend(items.iter().cloned());

    push(&mut args, "--ro-bind");
    push(&mut args, "/");
    push(&mut args, "/");
    push(&mut args, "--dev");
    push(&mut args, "/dev");
    push(&mut args, "--proc");
    push(&mut args, "/proc");
    push(&mut args, "--tmpfs");
    push(&mut args, "/tmp");
    push(&mut args, "--tmpfs");
    push(&mut args, "/dev/shm");
    push(&mut args, "--tmpfs");
    push(&mut args, "/run");
    if Path::new("/var/tmp").is_dir() {
        push(&mut args, "--tmpfs");
        push(&mut args, "/var/tmp");
    }
    for flag in [
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-net",
        "--unshare-cgroup-try",
        "--die-with-parent",
    ] {
        push(&mut args, flag);
    }
    // The box gets a clean environment: host API keys, tokens and other
    // secret variables are not inherited. Only a short safe whitelist passes.
    push(&mut args, "--clearenv");
    for (k, v) in [
        ("HOME", home.to_string_lossy().into_owned()),
        ("GUARD", "1".into()),
        (
            "USER",
            std::env::var("USER").unwrap_or_else(|_| "user".into()),
        ),
        (
            "LOGNAME",
            std::env::var("LOGNAME").unwrap_or_else(|_| "user".into()),
        ),
    ] {
        push(&mut args, "--setenv");
        push(&mut args, k);
        push(&mut args, &v);
    }
    let mut passed_rustup = false;
    for k in ["PATH", "TERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ"] {
        if let Ok(v) = std::env::var(k) {
            push(&mut args, "--setenv");
            push(&mut args, k);
            push(&mut args, &v);
        }
    }
    if let Ok(v) = std::env::var("RUSTUP_HOME") {
        push(&mut args, "--setenv");
        push(&mut args, "RUSTUP_HOME");
        push(&mut args, &v);
        passed_rustup = true;
    }
    if !passed_rustup && let Ok(host_home) = std::env::var("HOME") {
        let p = format!("{host_home}/.rustup");
        if Path::new(&p).is_dir() {
            push(&mut args, "--setenv");
            push(&mut args, "RUSTUP_HOME");
            push(&mut args, &p);
        }
    }
    for k in [
        "SSH_AUTH_SOCK",
        "DBUS_SESSION_BUS_ADDRESS",
        "WAYLAND_DISPLAY",
    ] {
        push(&mut args, "--unsetenv");
        push(&mut args, k);
    }
    // Configured secrets exist inside the box only as their stand-in names.
    for name in policy.secret_rules().keys() {
        let k = crate::secrets::standin(name);
        push(&mut args, "--setenv");
        push(&mut args, &k);
        push(&mut args, &k);
    }
    push(&mut args, "--chdir");
    push(&mut args, &project.to_string_lossy());

    // Home is visible read-only even when it lives under /tmp (tests).
    if home != Path::new("/") {
        push(&mut args, "--ro-bind");
        push(&mut args, &home.to_string_lossy());
        push(&mut args, &home.to_string_lossy());
    }

    // Hide real secrets: over each secret path mount a read-only decoy with a
    // fake canary key (or an empty mask if no canary was generated). If a
    // secret path is a symlink, hide its canonical target too.
    let token = canaries.first().map(String::as_str);
    let mut secret_targets: Vec<(PathBuf, String)> = Vec::new();
    let mut decoy_idx = 0usize;
    for secret in secret_paths::existing(&home) {
        let meta =
            fs::symlink_metadata(&secret).map_err(|e| format!("{}: {e}", secret.display()))?;
        let rel = secret
            .strip_prefix(&home)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| secret.to_string_lossy().into_owned());
        if meta.file_type().is_symlink() {
            if let Ok(real) = fs::canonicalize(&secret)
                && !secret_targets.iter().any(|(t, _)| t == &real)
            {
                secret_targets.push((real, rel));
            }
        } else if meta.is_dir() {
            if !secret_targets.iter().any(|(t, _)| t == &secret) {
                secret_targets.push((secret, rel));
            }
        } else {
            let s = secret.to_string_lossy().into_owned();
            if let Some(token) = token {
                let decoy = prepare_decoy(&canary_dir, decoy_idx, &rel, false, token)?;
                decoy_idx += 1;
                push(&mut args, "--ro-bind");
                push(&mut args, &decoy.to_string_lossy());
                push(&mut args, &s);
            } else {
                push(&mut args, "--ro-bind");
                push(&mut args, &empty_file_s);
                push(&mut args, &s);
            }
        }
    }
    for (target, rel) in secret_targets {
        let s = target.to_string_lossy().into_owned();
        let is_dir = fs::metadata(&target).map(|m| m.is_dir()).unwrap_or(false);
        if let Some(token) = token {
            let decoy = prepare_decoy(&canary_dir, decoy_idx, &rel, is_dir, token)?;
            decoy_idx += 1;
            push(&mut args, "--ro-bind");
            push(&mut args, &decoy.to_string_lossy());
            push(&mut args, &s);
        } else if is_dir {
            push(&mut args, "--tmpfs");
            push(&mut args, &s);
        } else {
            push(&mut args, "--ro-bind");
            push(&mut args, &empty_file_s);
            push(&mut args, &s);
        }
    }

    let mut writable_dirs: Vec<PathBuf> = vec![PathBuf::from("/tmp")];
    if Path::new("/var/tmp").is_dir() {
        writable_dirs.push(PathBuf::from("/var/tmp"));
    }
    writable_dirs.push(PathBuf::from("/dev"));
    writable_dirs.push(PathBuf::from("/dev/shm"));

    let mut placeholders: Vec<PathBuf> = Vec::new();
    let profile = agent.map(|a| a.to_ascii_lowercase()).unwrap_or_default();

    if profile.contains("claude") {
        let claude_dir = home.join(".claude");
        if !claude_dir.exists() {
            fs::create_dir_all(&claude_dir)
                .map_err(|e| format!("{}: {e}", claude_dir.display()))?;
        }
        if claude_dir.is_dir() {
            add(
                &mut args,
                &[
                    "--bind".into(),
                    claude_dir.to_string_lossy().into_owned(),
                    claude_dir.to_string_lossy().into_owned(),
                ][..],
            );
            writable_dirs.push(claude_dir.clone());
            let protected = [
                "settings.json",
                "settings.local.json",
                "hooks",
                "agents",
                "commands",
                "skills",
                "plugins",
            ];
            for rel in protected {
                let p = claude_dir.join(rel);
                if fs::symlink_metadata(&p).is_ok() {
                    add(
                        &mut args,
                        &[
                            "--ro-bind".into(),
                            p.to_string_lossy().into_owned(),
                            p.to_string_lossy().into_owned(),
                        ][..],
                    );
                } else if rel == "settings.json" || rel == "settings.local.json" || rel == "hooks" {
                    protect_missing(&mut args, &mut placeholders, &p, &empty_dir, rel == "hooks");
                }
            }
        }
        let claude_json = home.join(".claude.json");
        if !claude_json.exists() {
            fs::write(&claude_json, b"{}\n")
                .map_err(|e| format!("{}: {e}", claude_json.display()))?;
        }
        if claude_json.is_file() {
            add(
                &mut args,
                &[
                    "--bind".into(),
                    claude_json.to_string_lossy().into_owned(),
                    claude_json.to_string_lossy().into_owned(),
                ][..],
            );
            writable_dirs.push(claude_json);
        }
    } else if profile.contains("opencode") {
        let config_dir = home.join(".config/opencode");
        if !config_dir.exists() {
            fs::create_dir_all(&config_dir)
                .map_err(|e| format!("{}: {e}", config_dir.display()))?;
        }
        for rel in [
            ".local/share/opencode",
            ".local/state/opencode",
            ".cache/opencode",
        ] {
            let p = home.join(rel);
            if !p.exists() {
                fs::create_dir_all(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            }
            if p.is_dir() {
                add(
                    &mut args,
                    &[
                        "--bind".into(),
                        p.to_string_lossy().into_owned(),
                        p.to_string_lossy().into_owned(),
                    ][..],
                );
                writable_dirs.push(p);
            }
        }
    }

    // Project: writable (or narrowed by policy writable list; Landlock is the
    // hard wall, this bind keeps normal tools working).
    let ps = project.to_string_lossy().into_owned();
    if policy.writable().is_empty() {
        // Expose the project read-only (it may live under the /tmp tmpfs).
        add(&mut args, &["--ro-bind".into(), ps.clone(), ps.clone()][..]);
    } else if policy.writable().iter().any(|w| w == ".") {
        add(&mut args, &["--bind".into(), ps.clone(), ps.clone()][..]);
        writable_dirs.push(project.clone());
    } else {
        // Expose the whole project read-only first (even when it lives under
        // the /tmp tmpfs), then open only the allowed subfolders.
        add(&mut args, &["--ro-bind".into(), ps.clone(), ps.clone()][..]);
        for w in policy.writable() {
            let p = if w == "." {
                project.clone()
            } else {
                project.join(w)
            };
            if let Some(s) = p.to_str() {
                add(
                    &mut args,
                    &["--bind".into(), s.to_string(), s.to_string()][..],
                );
                writable_dirs.push(p);
            }
        }
    }

    // Protected project files: read-only copies of what exists, and empty
    // masks over what is missing (so an attacker cannot create a hook file).
    // When the whole project is read-only, the mount already protects them
    // and there is no writable mountpoint to place a mask over.
    if !policy.writable().is_empty() {
        let mut protected_paths: BTreeSet<PathBuf> = BTreeSet::new();
        for pat in policy.protected() {
            for p in resolve_protected(&project, pat)? {
                protected_paths.insert(p);
            }
        }
        // Drop paths beneath an already protected directory. Paths outside
        // the writable subfolders are already read-only via the project's
        // read-only bind, so they need no extra mask or bind over it.
        let mut kept: Vec<PathBuf> = Vec::new();
        for p in protected_paths {
            if kept
                .iter()
                .any(|k| k.is_dir() && p.starts_with(k) && p != *k)
            {
                continue;
            }
            if !under_writable(&project, &p, policy.writable()) {
                continue;
            }
            if let Some(s) = p.to_str() {
                if fs::symlink_metadata(&p).is_ok() {
                    add(
                        &mut args,
                        &["--ro-bind".into(), s.to_string(), s.to_string()][..],
                    );
                } else {
                    let is_dir = looks_like_dir_pattern(&p, &project);
                    protect_missing(&mut args, &mut placeholders, &p, &empty_dir, is_dir);
                }
            }
            kept.push(p);
        }
    }

    // The proxy Unix socket folder.
    add(
        &mut args,
        &[
            "--ro-bind".into(),
            socket_dir.to_string_lossy().into_owned(),
            "/run/guard".into(),
        ],
    );

    // Remove duplicates preserving order.
    let mut seen = BTreeSet::new();
    writable_dirs.retain(|p| seen.insert(p.clone()));

    Ok(BoxPlan {
        args,
        writable_dirs,
        placeholders,
        home,
        project,
        agent: agent.map(str::to_string),
        env: Vec::new(),
        profile_file: None,
        proxy_port: None,
        ca_file: None,
    })
}

pub(crate) fn under_writable(project: &Path, path: &Path, writable: &[String]) -> bool {
    let Ok(rel) = path.strip_prefix(project) else {
        return false;
    };
    let rel = rel.to_string_lossy().replace('\\', "/");
    writable
        .iter()
        .any(|w| w == "." || rel == *w || rel.starts_with(&format!("{w}/")))
}

#[cfg(target_os = "linux")]
fn prepare_decoy(
    base: &Path,
    idx: usize,
    rel: &str,
    is_dir: bool,
    token: &str,
) -> Result<PathBuf, String> {
    fs::create_dir_all(base).map_err(|e| format!("{}: {e}", base.display()))?;
    let p = base.join(format!("s{idx}"));
    if is_dir {
        fs::create_dir_all(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        for (name, content) in canary::decoy_files(rel, token) {
            let f = p.join(&name);
            fs::write(&f, content.as_bytes()).map_err(|e| format!("{}: {e}", f.display()))?;
        }
    } else {
        fs::write(&p, canary::decoy_file(rel, token).as_bytes())
            .map_err(|e| format!("{}: {e}", p.display()))?;
    }
    Ok(p)
}

#[cfg(target_os = "linux")]
fn protect_missing(
    args: &mut Vec<String>,
    placeholders: &mut Vec<PathBuf>,
    path: &Path,
    empty_dir: &Path,
    is_dir: bool,
) {
    if fs::symlink_metadata(path).is_ok() {
        return;
    }
    // Record absent ancestors up to the filesystem, so cleanup can remove
    // empty dirs bwrap created as mountpoints.
    let mut anc = path.parent();
    while let Some(p) = anc {
        if p.exists() {
            break;
        }
        if !placeholders.contains(&p.to_path_buf()) {
            placeholders.push(p.to_path_buf());
        }
        anc = p.parent();
    }
    if !placeholders.contains(&path.to_path_buf()) {
        placeholders.push(path.to_path_buf());
    }
    if is_dir {
        args.push("--ro-bind".into());
        args.push(empty_dir.to_string_lossy().into_owned());
    } else {
        args.push("--ro-bind".into());
        args.push(empty_dir.join("empty").to_string_lossy().into_owned());
    }
    args.push(path.to_string_lossy().into_owned());
}

#[cfg(target_os = "linux")]
pub(crate) fn looks_like_dir_pattern(path: &Path, project: &Path) -> bool {
    let rel = path
        .strip_prefix(project)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    rel == ".git/hooks"
        || rel.starts_with(".claude/hooks")
        || rel.starts_with(".claude/agents")
        || rel.starts_with(".claude/commands")
        || rel.starts_with(".claude/skills")
        || rel.starts_with(".claude/plugins")
        || rel.starts_with(".opencode/plugin")
        || rel.starts_with(".opencode/agent")
        || rel.starts_with(".opencode/command")
        || rel == ".github"
        || rel.ends_with("/**")
}

/// Expand a protected pattern (exact or with simple `*` / `**`) into existing
/// paths, or the path to mask when it is missing.
pub(crate) fn resolve_protected(project: &Path, pat: &str) -> Result<Vec<PathBuf>, String> {
    if pat.contains('*') {
        if let Some(prefix) = pat.split('*').next() {
            let base = prefix.trim_end_matches('/');
            if !base.is_empty() {
                return Ok(vec![project.join(base)]);
            }
        }
        // General glob: find matching existing paths by walking the project.
        let mut out = Vec::new();
        collect_glob(project, Path::new(""), pat, &mut out)?;
        return Ok(out);
    }
    let p = project.join(pat);
    Ok(vec![p])
}

fn collect_glob(
    project: &Path,
    rel: &Path,
    pat: &str,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let dir = project.join(rel);
    let Ok(entries) = fs::read_dir(&dir) else {
        return Ok(());
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let child_rel = if rel.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel.join(&name)
        };
        let child_str = child_rel.to_string_lossy().replace('\\', "/");
        let meta = match fs::symlink_metadata(e.path()) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_dir() {
            if pat.starts_with(&format!("{child_str}/"))
                || pat == format!("{child_str}/**")
                || glob_match(pat, &child_str)
            {
                out.push(e.path());
            } else if pat.contains('/') && glob_pat_prefix(pat, &child_str) {
                collect_glob(project, &child_rel, pat, out)?;
            }
        } else if glob_match(pat, &child_str) {
            out.push(e.path());
        }
    }
    Ok(())
}

fn glob_pat_prefix(pat: &str, prefix: &str) -> bool {
    let p = pat.split('/').collect::<Vec<_>>();
    let q = prefix.split('/').collect::<Vec<_>>();
    if q.len() > p.len() {
        return false;
    }
    for (a, b) in p.iter().zip(q.iter()) {
        if *a == "**" || glob_match(a, b) {
            return true;
        }
        if a != b {
            return false;
        }
    }
    true
}

fn glob_match(pat: &str, s: &str) -> bool {
    if let Some(prefix) = pat.strip_suffix("/**") {
        return s == prefix || s.starts_with(&format!("{prefix}/"));
    }
    if !pat.contains('/') && !pat.contains('*') {
        return s == pat;
    }
    // Component-wise match; `*` matches within a component.
    let p: Vec<&str> = pat.split('/').collect();
    let q: Vec<&str> = s.split('/').collect();
    if p.len() != q.len() {
        return false;
    }
    p.iter().zip(q.iter()).all(|(a, b)| {
        if *a == "**" || *a == "*" {
            true
        } else if let Some((pre, suf)) = a.split_once('*') {
            b.len() >= pre.len() + suf.len() && b.starts_with(pre) && b.ends_with(suf)
        } else {
            a == b
        }
    })
}

/// Remove placeholder files/dirs bwrap created if they are still empty.
pub fn cleanup_placeholders(placeholders: &[PathBuf]) {
    let mut list = placeholders.to_vec();
    list.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    for p in list {
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.is_dir() {
                let _ = fs::remove_dir(&p); // only removes if empty
            } else if meta.is_file() && meta.len() == 0 {
                let _ = fs::remove_file(&p);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn absolute(p: &Path) -> Result<PathBuf, String> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        std::env::current_dir()
            .map(|c| c.join(p))
            .map_err(|e| format!("cannot resolve {}: {e}", p.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn plan_has_box_isolates_secrets_and_protects_files() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let home = root.join("home");
        let project = root.join("project");
        let sock = root.join("sock");
        let empty = sock.join("empty");
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::write(home.join(".ssh/id_rsa"), "FAKE").unwrap();
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(project.join(".git/hooks")).unwrap();
        fs::write(project.join(".git/config"), "[core]\n").unwrap();
        fs::write(project.join(".mcp.json"), "{}").unwrap();
        fs::create_dir_all(&empty).unwrap();

        let p = Policy::default();
        let canary_dir = root.join("canaries");
        let dirs = BoxDirs {
            socket_dir: &sock,
            empty_dir: &empty,
            canary_dir: &canary_dir,
        };
        let token = "guard-canary-testtoken";
        let plan = plan(&p, &home, &project, Some("claude"), &dirs, &[token.into()]).unwrap();
        let a = plan.args.join(" ");
        assert!(a.contains("--unshare-net"), "{a}");
        assert!(a.contains("--unshare-pid"), "{a}");
        assert!(a.contains(&format!(
            "--bind {} {}",
            project.display(),
            project.display()
        )));
        // ~/.ssh is replaced by a read-only decoy directory containing a canary, not real keys.
        let ssh = home.join(".ssh");
        let ssh_arg = format!(
            "--ro-bind {} {}",
            canary_dir.join("s0").display(),
            ssh.display()
        );
        assert!(a.contains(&ssh_arg), "{a}");
        assert!(canary_dir.join("s0/id_rsa").exists());
        assert!(
            fs::read_to_string(home.join(".ssh/id_rsa"))
                .unwrap()
                .contains("FAKE")
        );
        assert!(
            fs::read_to_string(canary_dir.join("s0/id_rsa"))
                .unwrap()
                .contains(token)
        );
        assert!(a.contains(&format!(
            "--ro-bind {} {}",
            project.join(".git/config").display(),
            project.join(".git/config").display()
        )));
        assert!(
            a.contains("--ro-bind")
                && a.contains(&format!("--ro-bind {} /run/guard", sock.display()))
        );
        assert!(!a.contains("--new-session"));
        assert!(a.contains("--clearenv"), "{a}");
        // Only the short safe whitelist is passed; random host env vars are not.
        let allowed = [
            "HOME",
            "GUARD",
            "USER",
            "LOGNAME",
            "PATH",
            "TERM",
            "LANG",
            "LC_ALL",
            "LC_CTYPE",
            "TZ",
            "RUSTUP_HOME",
        ];
        let mut i = 0;
        while i < plan.args.len() {
            if plan.args[i] == "--setenv" && i + 1 < plan.args.len() {
                let key = &plan.args[i + 1];
                assert!(
                    allowed.contains(&key.as_str()) || key.starts_with("GUARD_SECRET_"),
                    "unexpected env passed into box: {key}"
                );
                i += 3;
            } else {
                i += 1;
            }
        }
        assert!(plan.writable_dirs.contains(&project));
        // .claude/settings.json did not exist, so it is masked (not created on host).
        let missing = project.join(".claude/settings.json");
        assert!(!missing.exists(), "plan must not create host files");
        let empty_file = empty.join("empty");
        assert!(
            a.contains(&format!(
                "--ro-bind {} {}",
                empty_file.display(),
                missing.display()
            )),
            "{a}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn narrowed_writable_keeps_project_read_only_and_opens_only_subfolder() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let home = root.join("home");
        let project = root.join("project");
        let sock = root.join("sock");
        let empty = sock.join("empty");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(project.join("notes")).unwrap();
        fs::create_dir_all(&empty).unwrap();
        let policy_file = root.join("guard.toml");
        fs::write(&policy_file, "[files]\nwritable = [\"notes\"]\n").unwrap();
        let p = Policy::load(None, Some(&policy_file)).unwrap();
        let canary_dir = root.join("canaries");
        let dirs = BoxDirs {
            socket_dir: &sock,
            empty_dir: &empty,
            canary_dir: &canary_dir,
        };
        let plan = plan(&p, &home, &project, None, &dirs, &[]).unwrap();
        let a = plan.args.join(" ");
        assert!(
            a.contains(&format!(
                "--ro-bind {} {}",
                project.display(),
                project.display()
            )),
            "{a}"
        );
        assert!(
            a.contains(&format!(
                "--bind {} {}",
                project.join("notes").display(),
                project.join("notes").display()
            )),
            "{a}"
        );
        assert!(plan.writable_dirs.contains(&project.join("notes")));
        assert!(
            !plan.writable_dirs.contains(&project),
            "{:?}",
            plan.writable_dirs
        );
    }

    #[test]
    fn placeholder_cleanup_removes_only_empty_created_paths() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a/b/file");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, "").unwrap();
        let list = vec![d.path().join("a"), d.path().join("a/b"), p.clone()];
        cleanup_placeholders(&list);
        assert!(!p.exists());
        assert!(!d.path().join("a").exists());
    }
}
