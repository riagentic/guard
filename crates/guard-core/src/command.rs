//! Command classification for approvals.
//!
//! Only commands that can reach past ordinary project work (containers,
//! clusters, services, package managers, privilege/mount tools) need a person.
//! The parser skips global options and their values before finding the real
//! subcommand, so `docker --log-level info run ...` is classified as `run`,
//! not as the value `info`. Unknown options fail safe (ask). Approval keys use
//! the exact argv, so an "always" answer for one command never covers a
//! different command with the same program.

use crate::approval::Question;
use sha2::{Digest, Sha256};

struct Spec {
    value_opts: &'static [&'static str],
    flag_opts: &'static [&'static str],
    short_value: &'static [char],
    short_flags: &'static [char],
    reports: &'static [&'static str],
    risky_verbs: &'static [&'static str],
    sentence: &'static str,
}

const HIGH_RISK: &[&str] = &[
    "delete",
    "remove",
    "rm",
    "rmi",
    "prune",
    "uninstall",
    "purge",
    "destroy",
    "stop",
    "kill",
    "restart",
    "run",
    "exec",
    "create",
    "apply",
    "edit",
    "patch",
    "replace",
    "scale",
    "drain",
    "cordon",
    "taint",
    "install",
    "download",
    "upgrade",
    "dist-upgrade",
    "autoremove",
    "clean",
    "mount",
    "umount",
    "chroot",
    "nsenter",
];

const DOCKER_SPEC: Spec = Spec {
    value_opts: &[
        "--config",
        "-c",
        "--context",
        "-H",
        "--host",
        "--log-level",
        "-l",
        "--tlscacert",
        "--tlscert",
        "--tlskey",
    ],
    flag_opts: &[
        "--debug",
        "-D",
        "--tls",
        "--tlsverify",
        "--version",
        "-v",
        "--help",
        "-h",
    ],
    short_value: &['c', 'H', 'l'],
    short_flags: &['D', 'v', 'h'],
    reports: &[
        "ps",
        "images",
        "inspect",
        "info",
        "version",
        "logs",
        "stats",
        "top",
        "port",
        "diff",
        "history",
        "search",
        "events",
        "system",
        "container",
        "image",
        "network",
        "volume",
    ],
    risky_verbs: &[
        "run",
        "exec",
        "create",
        "start",
        "stop",
        "restart",
        "kill",
        "rm",
        "rmi",
        "prune",
        "build",
        "push",
        "pull",
        "login",
        "logout",
        "commit",
        "cp",
        "rename",
        "update",
        "tag",
        "save",
        "load",
        "import",
        "export",
        "compose",
        "swarm",
        "stack",
        "volume",
        "network",
        "system",
        "container",
        "image",
    ],
    sentence: "This runs Docker/Podman, which can start code or change container state; inside guard's box it cannot reach host services.",
};

const KUBECTL_SPEC: Spec = Spec {
    value_opts: &[
        "--context",
        "--namespace",
        "-n",
        "--kubeconfig",
        "--server",
        "-s",
        "--token",
        "--user",
        "--cluster",
        "--as",
        "--as-group",
        "--as-uid",
        "--certificate-authority",
        "--client-certificate",
        "--client-key",
        "--request-timeout",
        "--cache-dir",
        "--v",
        "-v",
        "--username",
        "--password",
    ],
    flag_opts: &[
        "--insecure-skip-tls-verify",
        "--tls-server-name",
        "--disable-compression",
        "--match-server-version",
        "--warnings-as-errors",
        "--help",
        "-h",
    ],
    short_value: &['n', 's', 'v'],
    short_flags: &['h'],
    reports: &[
        "get",
        "describe",
        "logs",
        "explain",
        "version",
        "api-resources",
        "api-versions",
        "top",
        "cluster-info",
        "diff",
        "wait",
        "events",
        "auth",
        "plugin",
        "completion",
    ],
    risky_verbs: &[
        "apply",
        "create",
        "delete",
        "edit",
        "patch",
        "replace",
        "scale",
        "rollout",
        "set",
        "expose",
        "run",
        "exec",
        "cp",
        "attach",
        "drain",
        "cordon",
        "uncordon",
        "taint",
        "label",
        "annotate",
        "config",
        "delete",
        "port-forward",
        "proxy",
        "debug",
    ],
    sentence: "This runs kubectl, which can change a cluster or start code; inside guard's box it has no host network or credentials.",
};

const HELM_SPEC: Spec = Spec {
    value_opts: &[
        "--kube-context",
        "--namespace",
        "-n",
        "--kubeconfig",
        "--kube-apiserver",
        "--kube-token",
        "--kube-as-user",
        "--kube-as-group",
        "--kube-ca-file",
        "--kube-tls-server-name",
        "--registry-config",
        "--repository-cache",
        "--repository-config",
        "--burst-limit",
        "--qps",
        "--kube-version",
        "--debug",
        "--timeout",
    ],
    flag_opts: &["--help", "-h", "--version"],
    short_value: &['n'],
    short_flags: &['h'],
    reports: &[
        "list", "ls", "status", "get", "show", "version", "env", "search", "repo", "lint",
        "template",
    ],
    risky_verbs: &[
        "install",
        "upgrade",
        "uninstall",
        "delete",
        "rollback",
        "create",
        "package",
        "push",
        "pull",
        "dependency",
        "plugin",
        "repo",
    ],
    sentence: "This runs Helm, which can install, upgrade or delete cluster releases.",
};

const SYSTEMCTL_SPEC: Spec = Spec {
    value_opts: &[
        "--type",
        "-t",
        "--state",
        "--property",
        "-p",
        "--host",
        "-H",
        "--machine",
        "-M",
        "--root",
        "--kill-whom",
        "--kill-signal",
        "--signal",
        "-s",
        "--what",
        "--lines",
        "-n",
        "--output",
        "-o",
    ],
    flag_opts: &[
        "--all",
        "-a",
        "--failed",
        "--no-pager",
        "--no-legend",
        "--plain",
        "--user",
        "--system",
        "--now",
        "--quiet",
        "-q",
        "--force",
        "-f",
        "--version",
        "--help",
        "-h",
    ],
    short_value: &['t', 'p', 'H', 'M', 's', 'n', 'o'],
    short_flags: &['a', 'q', 'f', 'h'],
    reports: &[
        "status",
        "list-units",
        "list-unit-files",
        "list-sockets",
        "list-timers",
        "list-jobs",
        "show",
        "cat",
        "is-active",
        "is-enabled",
        "is-failed",
        "help",
    ],
    risky_verbs: &[
        "start",
        "stop",
        "restart",
        "reload",
        "try-restart",
        "reload-or-restart",
        "enable",
        "disable",
        "mask",
        "unmask",
        "kill",
        "isolate",
        "reboot",
        "poweroff",
        "halt",
        "daemon-reload",
        "set-property",
        "edit",
        "link",
        "revert",
        "preset",
    ],
    sentence: "This runs systemctl, which can start, stop or change services; inside guard's box it cannot reach host services.",
};

const PIP_SPEC: Spec = Spec {
    value_opts: &[
        "--log",
        "--log-file",
        "--cache-dir",
        "--proxy",
        "--timeout",
        "--retries",
        "--index-url",
        "-i",
        "--extra-index-url",
        "--trusted-host",
        "--cert",
        "--client-cert",
        "--python",
        "--exists-action",
        "--use-feature",
        "--config-settings",
        "--progress-bar",
        "--root",
        "--target",
        "-t",
        "--prefix",
        "--src",
        "--upgrade-strategy",
    ],
    flag_opts: &[
        "--isolated",
        "--require-virtualenv",
        "--no-cache-dir",
        "--disable-pip-version-check",
        "--no-color",
        "--quiet",
        "-q",
        "--verbose",
        "-v",
        "--version",
        "-V",
        "--help",
        "-h",
        "--user",
    ],
    short_value: &['i', 't'],
    short_flags: &['q', 'v', 'V', 'h'],
    reports: &[
        "list", "show", "freeze", "check", "help", "debug", "inspect",
    ],
    risky_verbs: &[
        "install",
        "uninstall",
        "download",
        "wheel",
        "cache",
        "hash",
        "config",
        "index",
    ],
    sentence: "This runs pip, which can install or remove Python packages and run their build code.",
};

const PM2_SPEC: Spec = Spec {
    value_opts: &[
        "--sort",
        "--format",
        "--lines",
        "--raw",
        "--node-args",
        "--name",
    ],
    flag_opts: &["--silent", "--no-color", "--version", "-v", "--help", "-h"],
    short_value: &[],
    short_flags: &['v', 'h'],
    reports: &[
        "list",
        "ls",
        "status",
        "show",
        "describe",
        "logs",
        "prettylist",
        "jlist",
        "env",
        "report",
    ],
    risky_verbs: &[
        "start",
        "stop",
        "restart",
        "reload",
        "delete",
        "del",
        "kill",
        "scale",
        "save",
        "resurrect",
        "update",
        "install",
        "uninstall",
        "link",
        "unlink",
        "flush",
        "reset",
        "reloadAll",
    ],
    sentence: "This runs pm2, which can start, stop or delete processes.",
};

const BREW_SPEC: Spec = Spec {
    value_opts: &["--prefix", "--cellar", "--repository", "--cache", "--env"],
    flag_opts: &["--version", "-v", "--help", "-h"],
    short_value: &[],
    short_flags: &['v', 'h'],
    reports: &[
        "list", "ls", "info", "search", "config", "doctor", "outdated", "deps", "uses", "home",
        "desc",
    ],
    risky_verbs: &[
        "install",
        "uninstall",
        "remove",
        "rm",
        "upgrade",
        "update",
        "reinstall",
        "link",
        "unlink",
        "tap",
        "untap",
        "pin",
        "unpin",
        "cleanup",
        "autoremove",
        "services",
        "cask",
        "bundle",
    ],
    sentence: "This runs Homebrew, which can install, remove or change software on the machine.",
};

const APT_SPEC: Spec = Spec {
    value_opts: &[
        "-o",
        "--option",
        "-c",
        "--config-file",
        "-t",
        "--target-release",
        "--arch",
    ],
    flag_opts: &[
        "-y",
        "--yes",
        "-q",
        "--quiet",
        "-qq",
        "--version",
        "-v",
        "--help",
        "-h",
    ],
    short_value: &['o', 'c', 't'],
    short_flags: &['y', 'q', 'v', 'h'],
    reports: &[
        "list",
        "show",
        "search",
        "policy",
        "depends",
        "rdepends",
        "changelog",
    ],
    risky_verbs: &[
        "install",
        "remove",
        "purge",
        "upgrade",
        "dist-upgrade",
        "full-upgrade",
        "autoremove",
        "clean",
        "autoclean",
        "source",
        "build-dep",
        "update",
        "edit-sources",
    ],
    sentence: "This runs a system package manager, which can change software outside the project.",
};

const ALWAYS_ASK: Spec = Spec {
    value_opts: &[],
    flag_opts: &["--version", "-V", "--help", "-h"],
    short_value: &[],
    short_flags: &['V', 'h'],
    reports: &[],
    risky_verbs: &[
        "install", "remove", "delete", "run", "exec", "mount", "umount", "chroot", "nsenter",
        "unshare",
    ],
    sentence: "This command can change the machine or bypass the normal box boundaries.",
};

fn spec_for(program: &str) -> Option<&'static Spec> {
    match program {
        "docker" | "podman" | "nerdctl" => Some(&DOCKER_SPEC),
        "kubectl" => Some(&KUBECTL_SPEC),
        "helm" => Some(&HELM_SPEC),
        "systemctl" => Some(&SYSTEMCTL_SPEC),
        "pip" | "pip3" => Some(&PIP_SPEC),
        "pm2" => Some(&PM2_SPEC),
        "brew" => Some(&BREW_SPEC),
        "apt" | "apt-get" => Some(&APT_SPEC),
        "sudo" | "su" | "mount" | "umount" | "chroot" | "nsenter" | "unshare" | "bwrap"
        | "iptables" | "nft" => Some(&ALWAYS_ASK),
        _ => None,
    }
}

fn program_name(argv0: &str) -> String {
    let base = std::path::Path::new(argv0)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(argv0)
        .to_ascii_lowercase();
    match base.as_str() {
        "pip3" => "pip".into(),
        "podman" => "docker".into(),
        "nerdctl" => "docker".into(),
        "apt-get" => "apt".into(),
        _ => base,
    }
}

/// Returns Some(question) when the command needs a person, None when it is an
/// ordinary command or a read-only report.
pub fn check(argv: &[String]) -> Option<Question> {
    if argv.is_empty() {
        return None;
    }
    let program = program_name(&argv[0]);
    let spec = spec_for(&program)?;
    let mut i = 1usize;
    let mut subcommand: Option<String> = None;
    let mut saw_help_or_version = false;
    while i < argv.len() {
        let t = &argv[i];
        if t == "--" {
            i += 1;
            if i < argv.len() {
                subcommand = Some(argv[i].clone());
            }
            break;
        }
        if let Some(long) = t.strip_prefix("--") {
            let (name, attached) = match long.split_once('=') {
                Some((n, _)) => (format!("--{n}"), true),
                None => (format!("--{long}"), false),
            };
            if spec.flag_opts.contains(&name.as_str()) {
                if name == "--version" || name == "--help" {
                    saw_help_or_version = true;
                }
                i += 1;
                continue;
            }
            if spec.value_opts.contains(&name.as_str()) {
                i += if attached { 1 } else { 2 };
                if i > argv.len() {
                    return Some(question(&program, argv, "unknown", "unknown option value"));
                }
                continue;
            }
            // Unknown global option: it might take the real verb as its value.
            return Some(question(
                &program,
                argv,
                "unknown",
                &format!("unknown option {name}"),
            ));
        }
        if t.starts_with('-') && t.len() > 1 {
            let mut chars = t[1..].chars().peekable();
            let mut consumed_next = false;
            while let Some(c) = chars.next() {
                if spec.short_value.contains(&c) {
                    if chars.peek().is_some() {
                        // Value attached to this token.
                    } else {
                        consumed_next = true;
                    }
                    break;
                }
                if spec.short_flags.contains(&c) {
                    if c == 'h' || c == 'V' {
                        saw_help_or_version = true;
                    }
                    continue;
                }
                return Some(question(
                    &program,
                    argv,
                    "unknown",
                    &format!("unknown short option -{c}"),
                ));
            }
            i += if consumed_next { 2 } else { 1 };
            if i > argv.len() {
                return Some(question(&program, argv, "unknown", "missing option value"));
            }
            continue;
        }
        subcommand = Some(t.clone());
        i += 1;
        break;
    }

    let Some(sub) = subcommand else {
        if saw_help_or_version {
            return None;
        }
        return Some(question(&program, argv, "unknown", "no subcommand found"));
    };
    let sub_lower = sub.to_ascii_lowercase();
    if !spec.reports.contains(&sub_lower.as_str()) {
        let risk = if HIGH_RISK.contains(&sub_lower.as_str()) {
            "high"
        } else {
            "medium"
        };
        return Some(question(&program, argv, &sub_lower, risk));
    }
    // A report verb followed by a hidden mutating verb (for example
    // `systemctl status stop nginx`) must still ask.
    let rest: Vec<String> = argv[i..].to_vec();
    let mut positional = Vec::new();
    let mut j = 0usize;
    while j < rest.len() {
        let t = &rest[j];
        if let Some(long) = t.strip_prefix("--") {
            let (name, attached) = match long.split_once('=') {
                Some((n, _)) => (format!("--{n}"), true),
                None => (format!("--{long}"), false),
            };
            if !attached && spec.value_opts.contains(&name.as_str()) {
                j += 2;
                continue;
            }
            j += 1;
            continue;
        }
        if t.starts_with('-') && t.len() > 1 {
            if t.len() == 2
                && let Some(c) = t.chars().nth(1)
                && spec.short_value.contains(&c)
            {
                j += 2;
                continue;
            }
            j += 1;
            continue;
        }
        positional.push(t.to_ascii_lowercase());
        j += 1;
    }
    if let Some(v) = positional
        .iter()
        .find(|v| spec.risky_verbs.contains(&v.as_str()) || HIGH_RISK.contains(&v.as_str()))
    {
        return Some(question(&program, argv, v, "high"));
    }
    None
}

fn question(program: &str, argv: &[String], verb: &str, risk: &str) -> Question {
    let spec = spec_for(program).unwrap_or(&ALWAYS_ASK);
    let display = display_argv(argv);
    let key = command_key(argv);
    Question {
        kind: "command".into(),
        key,
        risk: if risk == "unknown" { "medium" } else { risk }.into(),
        action: display,
        location: "sandboxed project folder".into(),
        amount: "1 command".into(),
        sentence: match verb {
            "unknown" => format!(
                "{} (verb could not be classified safely: {}).",
                spec.sentence, risk
            ),
            v => format!("{} Verb: {}.", spec.sentence, v),
        },
        taint: false,
    }
}

fn display_argv(argv: &[String]) -> String {
    let mut out = String::new();
    for (idx, a) in argv.iter().take(24).enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let plain = !a.is_empty()
            && a.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_./:=@,+".contains(c));
        if plain {
            out.push_str(a);
        } else {
            out.push('\'');
            out.push_str(&a.replace('\'', "'\\''"));
            out.push('\'');
        }
    }
    if out.chars().count() > 320 {
        out = out.chars().take(319).collect::<String>() + "…";
    }
    out
}

fn command_key(argv: &[String]) -> String {
    let mut h = Sha256::new();
    h.update(program_name(&argv[0]).as_bytes());
    for a in &argv[1..] {
        h.update([0u8]);
        h.update(a.as_bytes());
    }
    let d = h.finalize();
    let mut s = String::from("command:");
    for b in d.iter().take(16) {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> String {
        s.to_string()
    }

    #[test]
    fn harmless_report_commands_do_not_ask() {
        for cmd in [
            "docker ps",
            "docker --log-level info ps",
            "docker --log-level info images",
            "kubectl get pods",
            "kubectl --context prod get services",
            "systemctl status nginx",
            "systemctl --type status list-units",
            "pip list",
            "pip --log list freeze",
            "brew list",
            "helm list",
            "docker --version",
        ] {
            let argv: Vec<String> = cmd.split_whitespace().map(v).collect();
            assert!(check(&argv).is_none(), "{cmd}");
        }
    }

    #[test]
    fn option_values_cannot_hide_a_dangerous_subcommand() {
        for (cmd, verb) in [
            (
                "docker --log-level info run --rm -v /:/h alpine true",
                "run",
            ),
            ("docker --log-level info run --rm evil", "run"),
            ("pip --log list install ./evil", "install"),
            ("pip --cache-dir list download ./evil", "download"),
            ("systemctl --type status stop nginx", "stop"),
            ("kubectl --context status delete ns production", "delete"),
            ("kubectl -n status delete pod x", "delete"),
            ("pm2 --silent status delete all", "delete"),
            (
                "helm --kube-context status uninstall myrelease",
                "uninstall",
            ),
            ("brew --prefix list uninstall --force node", "uninstall"),
        ] {
            let argv: Vec<String> = cmd.split_whitespace().map(v).collect();
            let q = check(&argv).unwrap_or_else(|| panic!("should ask: {cmd}"));
            assert!(q.key.starts_with("command:"), "{cmd}");
            assert!(q.sentence.contains(verb), "{}: {}", cmd, q.sentence);
            assert!(
                q.action.contains("docker")
                    || q.action.contains("pip")
                    || q.action.contains("systemctl")
                    || q.action.contains("kubectl")
                    || q.action.contains("pm2")
                    || q.action.contains("helm")
                    || q.action.contains("brew"),
                "{cmd}"
            );
        }
    }

    #[test]
    fn unknown_options_and_commands_fail_safe_to_ask() {
        let argv: Vec<String> = "docker --mystery info run evil"
            .split_whitespace()
            .map(v)
            .collect();
        assert!(check(&argv).is_some());
        let argv: Vec<String> = "kubectl".split_whitespace().map(v).collect();
        assert!(check(&argv).is_some());
        let argv: Vec<String> = "docker run hello".split_whitespace().map(v).collect();
        let q = check(&argv).unwrap();
        assert_eq!(q.risk, "high");
        // A different argv with the same program never shares an always key.
        let argv2: Vec<String> = "docker run --privileged -v /:/host evil"
            .split_whitespace()
            .map(v)
            .collect();
        assert_ne!(q.key, check(&argv2).unwrap().key);
    }

    #[test]
    fn ordinary_commands_are_not_risky() {
        for cmd in [
            "ls -la",
            "git status",
            "/home/user/project/bin/tool --flag value",
            "cargo build --offline",
        ] {
            let argv: Vec<String> = cmd.split_whitespace().map(v).collect();
            assert!(check(&argv).is_none(), "{cmd}");
        }
    }
}
