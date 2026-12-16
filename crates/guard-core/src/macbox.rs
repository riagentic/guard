//! The macOS box: a Seatbelt (`sandbox-exec`) profile plus a shadow home
//! folder that replaces hidden secret paths with canary decoys.
//!
//! macOS has no mount namespaces and no seccomp; the sandbox restricts reads
//! (secret paths are denied; the box's HOME is the shadow folder with decoys),
//! writes (only the project, temp folders and the agent's own state), and
//! network (only the loopback port of guard's proxy). The box gets a clean
//! environment through `env -i`. There is no kernel exec gate on macOS:
//! risky commands are contained by the sandbox but not intercepted.

use crate::boxargs::{self, BoxDirs, BoxPlan};
use crate::canary;
use crate::policy::Policy;
use crate::secret_paths;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const BASE_PROFILE: &str = "\
(version 1)
(deny default)
(allow process*)
(allow signal)
(allow sysctl-read)
(allow mach-lookup)
(allow ipc-posix-shm*)
(allow file-read*)
(allow file-ioctl)
(allow user-preference-read)
(allow file-map-executable)
(allow file-write*
  (literal \"/dev/null\")
  (literal \"/dev/tty\")
  (literal \"/dev/stdout\")
  (literal \"/dev/stderr\")
  (literal \"/dev/zero\")
  (subpath \"/dev/fd\"))
";

pub fn plan(
    policy: &Policy,
    home: &Path,
    project: &Path,
    agent: Option<&str>,
    dirs: &BoxDirs,
    canaries: &[String],
) -> Result<BoxPlan, String> {
    let home = fs::canonicalize(home)
        .map_err(|e| format!("cannot resolve home {}: {e}", home.display()))?;
    let project = fs::canonicalize(project)
        .map_err(|e| format!("cannot resolve project {}: {e}", project.display()))?;
    if !project.is_dir() {
        return Err(format!("project folder not found: {}", project.display()));
    }
    let socket_dir = fs::canonicalize(dirs.socket_dir).map_err(|e| {
        format!(
            "cannot resolve socket folder {}: {e}",
            dirs.socket_dir.display()
        )
    })?;
    let guard_dir = socket_dir;
    let shadow = guard_dir.join("box-home");
    if shadow.exists() {
        let _ = fs::remove_dir_all(&shadow);
    }
    fs::create_dir_all(&shadow).map_err(|e| format!("{}: {e}", shadow.display()))?;
    let _ = fs::set_permissions(&shadow, fs::Permissions::from_mode(0o700));

    let token = canaries.first().map(String::as_str);

    // Existing secret paths under the real home: their contents are denied to
    // the box, and the shadow home replaces them with canary decoys.
    let mut secret_rels: BTreeSet<String> = BTreeSet::new();
    let mut read_deny: Vec<PathBuf> = Vec::new();
    for secret in secret_paths::existing(&home) {
        let rel = secret
            .strip_prefix(&home)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| secret.to_string_lossy().into_owned());
        secret_rels.insert(rel);
        read_deny.push(secret.clone());
        if fs::symlink_metadata(&secret)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
            && let Ok(target) = fs::canonicalize(&secret)
            && !read_deny.contains(&target)
        {
            read_deny.push(target);
        }
    }
    build_shadow(&home, &shadow, "", &secret_rels, token)?;

    let mut writable: Vec<PathBuf> = Vec::new();
    let mut home_writable: Vec<PathBuf> = Vec::new();
    let mut project_writable: Vec<PathBuf> = Vec::new();
    let add_write = |p: &Path, list: &mut Vec<PathBuf>| {
        if let Ok(c) = fs::canonicalize(p)
            && !list.contains(&c)
        {
            list.push(c);
        }
    };
    add_write(Path::new("/tmp"), &mut writable);
    add_write(Path::new("/var/tmp"), &mut writable);
    if let Ok(t) = std::env::var("TMPDIR") {
        add_write(Path::new(&t), &mut writable);
    } else if let Ok(t) = std::env::temp_dir().canonicalize() {
        add_write(&t, &mut writable);
    }

    // Denied write paths for protected run-later files and guard folders.
    let mut write_deny: Vec<PathBuf> = Vec::new();
    let profile = agent.map(|a| a.to_ascii_lowercase()).unwrap_or_default();

    // Agent state folders work like on Linux: they live in the real home and
    // are writable, except the files that could make the agent run code later.
    if profile.contains("claude") {
        let claude_dir = home.join(".claude");
        if !claude_dir.exists() {
            fs::create_dir_all(&claude_dir)
                .map_err(|e| format!("{}: {e}", claude_dir.display()))?;
        }
        if claude_dir.is_dir() {
            add_write(&claude_dir, &mut home_writable);
            for rel in [
                "settings.json",
                "settings.local.json",
                "hooks",
                "agents",
                "commands",
                "skills",
                "plugins",
            ] {
                write_deny.push(claude_dir.join(rel));
            }
        }
        let claude_json = home.join(".claude.json");
        if !claude_json.exists() {
            fs::write(&claude_json, b"{}\n")
                .map_err(|e| format!("{}: {e}", claude_json.display()))?;
        }
        if claude_json.is_file() {
            add_write(&claude_json, &mut home_writable);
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
                add_write(&p, &mut home_writable);
            }
        }
    }

    // Project: writable as a whole, or only the narrowed writable folders.
    // Every other project path is denied (even when TMPDIR is the parent of
    // a test project), then the allowed part is opened again.
    if !policy.writable().is_empty() {
        if policy.writable().iter().any(|w| w == ".") {
            add_write(&project, &mut project_writable);
        } else {
            for w in policy.writable() {
                let p = if w == "." {
                    project.clone()
                } else {
                    project.join(w)
                };
                add_write(&p, &mut project_writable);
            }
        }
        let mut protected_paths: BTreeSet<PathBuf> = BTreeSet::new();
        for pat in policy.protected() {
            for p in boxargs::resolve_protected(&project, pat)? {
                protected_paths.insert(p);
            }
        }
        for p in protected_paths {
            if boxargs::under_writable(&project, &p, policy.writable()) {
                write_deny.push(p);
            }
        }
    }

    // The guard socket folder (sockets, CA, shadow home, profile) is never
    // writable from the box, even when it lives under /tmp or TMPDIR.
    write_deny.push(guard_dir.clone());

    let mut text = String::from(BASE_PROFILE);
    for p in &writable {
        text.push_str(&format!("(allow file-write* (subpath {}))\n", q(p)));
    }
    // Nothing under the real home or the project is writable by default,
    // even when they happen to live under TMPDIR (tests do this); only the
    // agent's own state folders and the allowed project part are opened
    // again, then protected files and the guard folder are denied.
    if home != Path::new("/") {
        text.push_str(&format!("(deny file-write* (subpath {}))\n", q(&home)));
    }
    for p in &home_writable {
        text.push_str(&format!("(allow file-write* (subpath {}))\n", q(p)));
    }
    text.push_str(&format!("(deny file-write* (subpath {}))\n", q(&project)));
    for p in &project_writable {
        text.push_str(&format!("(allow file-write* (subpath {}))\n", q(p)));
    }
    for p in &write_deny {
        text.push_str(&format!("(deny file-write* (subpath {}))\n", q(p)));
    }
    for p in &read_deny {
        text.push_str(&format!("(deny file-read* (subpath {}))\n", q(p)));
    }

    let profile_file = guard_dir.join("box.sb");
    fs::write(&profile_file, text.as_bytes())
        .map_err(|e| format!("{}: {e}", profile_file.display()))?;
    let _ = fs::set_permissions(&profile_file, fs::Permissions::from_mode(0o600));

    let mut env: Vec<(String, String)> = vec![
        ("HOME".into(), shadow.to_string_lossy().into_owned()),
        ("GUARD".into(), "1".into()),
        (
            "USER".into(),
            std::env::var("USER").unwrap_or_else(|_| "user".into()),
        ),
        (
            "LOGNAME".into(),
            std::env::var("LOGNAME").unwrap_or_else(|_| "user".into()),
        ),
    ];
    let mut passed_rustup = false;
    for k in ["PATH", "TERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ"] {
        if let Ok(v) = std::env::var(k) {
            env.push((k.into(), v));
        }
    }
    if let Ok(v) = std::env::var("RUSTUP_HOME") {
        env.push(("RUSTUP_HOME".into(), v));
        passed_rustup = true;
    }
    if !passed_rustup && let Ok(host_home) = std::env::var("HOME") {
        let p = format!("{host_home}/.rustup");
        if Path::new(&p).is_dir() {
            env.push(("RUSTUP_HOME".into(), p));
        }
    }
    for name in policy.secret_rules().keys() {
        let k = crate::secrets::standin(name);
        env.push((k.clone(), k));
    }

    let placeholders: Vec<PathBuf> = Vec::new();

    Ok(BoxPlan {
        args: Vec::new(),
        writable_dirs: {
            let mut all = writable.clone();
            for p in home_writable.iter().chain(project_writable.iter()) {
                if !all.contains(p) {
                    all.push(p.clone());
                }
            }
            all
        },
        placeholders,
        home,
        project,
        agent: agent.map(str::to_string),
        env,
        profile_file: Some(profile_file),
        proxy_port: None,
        ca_file: None,
    })
}

/// Quote a path for a Seatbelt profile string literal.
fn q(p: &Path) -> String {
    let s = p.to_string_lossy();
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn build_shadow(
    real_dir: &Path,
    shadow_dir: &Path,
    rel_prefix: &str,
    secrets: &BTreeSet<String>,
    token: Option<&str>,
) -> Result<(), String> {
    let entries = match fs::read_dir(real_dir) {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };
    fs::create_dir_all(shadow_dir).map_err(|e| format!("{}: {e}", shadow_dir.display()))?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_s = name.to_string_lossy().into_owned();
        let rel = if rel_prefix.is_empty() {
            name_s.clone()
        } else {
            format!("{rel_prefix}/{name_s}")
        };
        let real = entry.path();
        let target = shadow_dir.join(&name);
        if secrets.contains(&rel) {
            let is_dir = fs::metadata(&real).map(|m| m.is_dir()).unwrap_or(false);
            write_decoy(&target, &rel, is_dir, token)?;
        } else if secrets.iter().any(|s| s.starts_with(&format!("{rel}/"))) {
            let dir = fs::canonicalize(&real).unwrap_or_else(|_| real.clone());
            build_shadow(&dir, &target, &rel, secrets, token)?;
        } else {
            std::os::unix::fs::symlink(&real, &target)
                .map_err(|e| format!("{}: {e}", target.display()))?;
        }
    }
    Ok(())
}

fn write_decoy(path: &Path, rel: &str, is_dir: bool, token: Option<&str>) -> Result<(), String> {
    if is_dir {
        fs::create_dir_all(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if let Some(t) = token {
            for (name, content) in canary::decoy_files(rel, t) {
                let f = path.join(&name);
                fs::write(&f, content.as_bytes()).map_err(|e| format!("{}: {e}", f.display()))?;
            }
        }
    } else {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let content = token
            .map(|t| canary::decoy_file(rel, t))
            .unwrap_or_default();
        fs::write(path, content.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

pub fn spawn_command(plan: &BoxPlan, command: &[String]) -> Command {
    let profile = plan
        .profile_file
        .as_ref()
        .expect("macOS box plan has a profile file");
    let mut cmd = Command::new("/usr/bin/sandbox-exec");
    cmd.arg("-f").arg(profile);
    cmd.arg("/usr/bin/env").arg("-i");
    for (k, v) in &plan.env {
        cmd.arg(format!("{k}={v}"));
    }
    if let Some(port) = plan.proxy_port {
        let url = format!("http://127.0.0.1:{port}");
        for k in [
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            cmd.arg(format!("{k}={url}"));
        }
    }
    if let Some(ca) = &plan.ca_file {
        let ca = ca.to_string_lossy();
        for k in [
            "SSL_CERT_FILE",
            "NODE_EXTRA_CA_CERTS",
            "CURL_CA_BUNDLE",
            "REQUESTS_CA_BUNDLE",
            "PIP_CERT",
            "GIT_SSL_CAINFO",
            "AWS_CA_BUNDLE",
            "DENO_CERT",
            "NPM_CONFIG_CAFILE",
            "YARN_CA_FILE",
        ] {
            cmd.arg(format!("{k}={ca}"));
        }
    }
    cmd.current_dir(&plan.project);
    cmd.args(command);
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boxargs::BoxDirs;
    use crate::policy::Policy;

    #[test]
    fn plan_builds_shadow_home_and_profile_rules() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let home = root.join("home");
        let project = root.join("project");
        let sock = root.join("sock");
        let empty = sock.join("empty");
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::write(home.join(".ssh/id_rsa"), "REAL").unwrap();
        fs::write(home.join("note.txt"), "hello").unwrap();
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(project.join(".git/hooks")).unwrap();
        fs::write(project.join(".git/config"), "[core]\n").unwrap();
        fs::write(project.join(".mcp.json"), "{}").unwrap();
        fs::create_dir_all(&empty).unwrap();
        let canary_dir = root.join("canaries");
        let dirs = BoxDirs {
            socket_dir: &sock,
            empty_dir: &empty,
            canary_dir: &canary_dir,
        };
        let token = "guard-canary-testtoken";
        let plan = plan(
            &Policy::default(),
            &home,
            &project,
            Some("claude"),
            &dirs,
            &[token.into()],
        )
        .unwrap();
        let profile = fs::read_to_string(plan.profile_file.as_ref().unwrap()).unwrap();
        assert!(profile.contains("(deny default)"), "{profile}");
        let home_c = fs::canonicalize(&home).unwrap();
        let project_c = fs::canonicalize(&project).unwrap();
        let sock_c = fs::canonicalize(&sock).unwrap();
        assert!(
            profile.contains(&format!(
                "(deny file-read* (subpath {}))",
                q(&home_c.join(".ssh"))
            )),
            "{profile}"
        );
        let allow_line = format!("(allow file-write* (subpath {}))", q(&project_c));
        let deny_home = format!("(deny file-write* (subpath {}))", q(&home_c));
        let deny_sock = format!("(deny file-write* (subpath {}))", q(&sock_c));
        assert!(profile.contains(&allow_line), "{profile}");
        assert!(profile.contains(&deny_home), "{profile}");
        assert!(profile.contains(&deny_sock), "{profile}");
        // Home and the project are denied before the allowed project part
        // is opened again, and protected paths and the guard folder come
        // after that allow (last match wins).
        let deny_project = format!("(deny file-write* (subpath {}))", q(&project_c));
        assert!(profile.find(&deny_home).unwrap() < profile.find(&allow_line).unwrap());
        assert!(profile.find(&deny_project).unwrap() > profile.find(&deny_home).unwrap());
        assert!(profile.find(&deny_project).unwrap() < profile.find(&allow_line).unwrap());
        assert!(profile.find(&deny_sock).unwrap() > profile.find(&allow_line).unwrap());
        // The shadow home replaces real secrets with canary decoys and links
        // everything else to the real home without touching it.
        let shadow = sock_c.join("box-home");
        let decoy = fs::read_to_string(shadow.join(".ssh/id_rsa")).unwrap();
        assert!(decoy.contains(token));
        assert!(
            shadow
                .join("note.txt")
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            plan.env.iter().find(|(k, _)| k == "HOME").unwrap().1,
            shadow.to_string_lossy().to_string()
        );
        assert_eq!(
            fs::read_to_string(home.join(".ssh/id_rsa")).unwrap(),
            "REAL"
        );
        assert_eq!(fs::read_to_string(project.join(".mcp.json")).unwrap(), "{}");
        // A protected project file is denied after the writable project allow.
        let protected = format!(
            "(deny file-write* (subpath {}))",
            q(&project_c.join(".git/config"))
        );
        assert!(profile.contains(&protected), "{profile}");
        assert!(profile.find(&protected).unwrap() > profile.find(&allow_line).unwrap());
    }
}
