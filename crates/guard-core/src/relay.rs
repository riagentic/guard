//! The helper inside the box: brings loopback up, listens on
//! 127.0.0.1:<port>, forwards to the proxy Unix socket, starts the agent
//! with Landlock, seccomp and resource limits, and supervises it.

use std::ffi::CString;
use std::io::{self, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub struct RelayOptions {
    pub socket: String,
    pub allow_write: Vec<String>,
    pub command: Vec<String>,
}

pub fn parse_args(args: &[String]) -> Result<RelayOptions, String> {
    let mut socket = None;
    let mut allow_write = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => {
                i += 1;
                socket = args.get(i).cloned();
            }
            "--allow-write" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    return Err("--allow-write needs a path".into());
                };
                allow_write.push(p.clone());
            }
            "--" => {
                let command = args[i + 1..].to_vec();
                if command.is_empty() {
                    return Err("relay: no command after --".into());
                }
                let socket = socket.ok_or("relay: --socket is required")?;
                return Ok(RelayOptions {
                    socket,
                    allow_write,
                    command,
                });
            }
            other => return Err(format!("relay: unknown argument {other}")),
        }
        i += 1;
    }
    Err("relay: missing -- <command>".into())
}

/// Entry point for the hidden `guard __relay` subcommand. Returns an exit code.
pub fn run(args: &[String]) -> i32 {
    let opts = match parse_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("guard: {e}");
            return 2;
        }
    };
    if let Err(e) = bring_loopback_up() {
        eprintln!("guard relay: loopback: {e}");
        return 1;
    }
    let listener = match TcpListener::bind(("127.0.0.1", 0)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("guard relay: bind 127.0.0.1: {e}");
            return 1;
        }
    };
    let port = match listener.local_addr() {
        Ok(a) => a.port(),
        Err(e) => {
            eprintln!("guard relay: local_addr: {e}");
            return 1;
        }
    };
    if let Err(e) = listener.set_nonblocking(true) {
        eprintln!("guard relay: listener: {e}");
        return 1;
    }
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let socket_path = opts.socket.clone();
    std::thread::spawn(move || {
        while !stop_thread.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let sp = socket_path.clone();
                    std::thread::spawn(move || {
                        let _ = forward(stream, &sp);
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    });

    // Relay stays alive through Ctrl-C and reports the child's status.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
    }

    let proxy_url = format!("http://127.0.0.1:{port}");
    let mut cmd = Command::new(&opts.command[0]);
    cmd.args(&opts.command[1..]);
    for k in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        cmd.env(k, &proxy_url);
    }
    cmd.env_remove("NO_PROXY");
    cmd.env_remove("no_proxy");
    cmd.env("GUARD", "1");
    // Trust guard's local CA only inside the box (the bound bundle includes
    // the normal system roots plus guard's per-session CA).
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
        cmd.env(k, "/run/guard/ca.pem");
    }

    let allow: Vec<PathBuf> = opts.allow_write.iter().map(PathBuf::from).collect();
    let bpf = seccomp_filter();
    let c_allow: Vec<CString> = allow
        .iter()
        .filter_map(|p| CString::new(p.to_string_lossy().as_bytes().to_vec()).ok())
        .collect();
    let bpf = Arc::new(bpf);
    let bpf_child = bpf.clone();
    unsafe {
        cmd.pre_exec(move || {
            // Reset terminal signals for the agent.
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            libc::signal(libc::SIGQUIT, libc::SIG_DFL);
            set_rlimits()?;
            apply_landlock(&c_allow)?;
            apply_seccomp(&bpf_child)?;
            Ok(())
        });
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("guard relay: cannot start {}: {e}", opts.command[0]);
            return 127;
        }
    };
    let status = match child.wait() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("guard relay: wait: {e}");
            return 1;
        }
    };
    stop.store(true, Ordering::SeqCst);
    use std::os::unix::process::ExitStatusExt;
    if let Some(c) = status.code() {
        c
    } else if let Some(s) = status.signal() {
        128 + s
    } else {
        1
    }
}

fn forward(mut tcp: TcpStream, socket: &str) -> io::Result<()> {
    let mut unix = match UnixStream::connect(socket) {
        Ok(u) => u,
        Err(_) => {
            let _ = tcp.write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 27\r\nConnection: close\r\n\r\nproxy socket unreachable\n",
            );
            return Ok(());
        }
    };
    let _ = tcp.set_nodelay(true);
    let mut tcp2 = tcp.try_clone()?;
    let mut unix2 = unix.try_clone()?;
    let t = std::thread::spawn(move || {
        let _ = io::copy(&mut tcp2, &mut unix2);
        let _ = unix2.shutdown(std::net::Shutdown::Write);
    });
    let _ = io::copy(&mut unix, &mut tcp);
    let _ = tcp.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
    Ok(())
}

fn bring_loopback_up() -> io::Result<()> {
    #[repr(C)]
    struct IfReq {
        name: [u8; 16],
        data: [u8; 24],
    }
    const SIOCGIFFLAGS: libc::c_ulong = 0x8913;
    const SIOCSIFFLAGS: libc::c_ulong = 0x8914;
    const IFF_UP: i16 = 0x1;
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut req = IfReq {
        name: [0; 16],
        data: [0; 24],
    };
    req.name[..2].copy_from_slice(b"lo");
    let r = unsafe { libc::ioctl(fd, SIOCGIFFLAGS, &mut req) };
    if r < 0 {
        let e = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }
    let flags = i16::from_ne_bytes([req.data[0], req.data[1]]);
    if flags & IFF_UP != 0 {
        unsafe { libc::close(fd) };
        return Ok(());
    }
    let flags = flags | IFF_UP;
    req.data[0..2].copy_from_slice(&flags.to_ne_bytes());
    let r = unsafe { libc::ioctl(fd, SIOCSIFFLAGS, &mut req) };
    let res = if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    };
    unsafe { libc::close(fd) };
    res
}

fn set_rlimits() -> io::Result<()> {
    let pairs: &[(u32, u64)] = &[
        (libc::RLIMIT_CORE, 0),
        (libc::RLIMIT_FSIZE, 2 * 1024 * 1024 * 1024),
        (libc::RLIMIT_NOFILE, 8192),
        (libc::RLIMIT_AS, 16 * 1024 * 1024 * 1024),
    ];
    for &(res, want) in pairs {
        let mut cur = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit(res, &mut cur) } != 0 {
            continue;
        }
        let target = want.min(cur.rlim_max);
        let lim = libc::rlimit {
            rlim_cur: target as libc::rlim_t,
            rlim_max: cur.rlim_max,
        };
        if unsafe { libc::setrlimit(res, &lim) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

// ---- Landlock -------------------------------------------------------------

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

fn landlock_abi() -> i64 {
    unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    }
}

fn apply_landlock(paths: &[CString]) -> io::Result<()> {
    let abi = landlock_abi();
    if abi < 1 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Landlock is not available on this kernel; refusing to run without the second wall",
        ));
    }
    let mut handled = LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_CHAR
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SOCK
        | LANDLOCK_ACCESS_FS_MAKE_FIFO
        | LANDLOCK_ACCESS_FS_MAKE_BLOCK
        | LANDLOCK_ACCESS_FS_MAKE_SYM;
    if abi >= 2 {
        handled |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        handled |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    let attr = RulesetAttr {
        handled_access_fs: handled,
    };
    let rfd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const RulesetAttr,
            std::mem::size_of::<RulesetAttr>(),
            0u32,
        )
    };
    if rfd < 0 {
        return Err(io::Error::last_os_error());
    }
    let rfd = rfd as i32;
    for p in paths {
        let fd = unsafe { libc::open(p.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOENT) {
                continue;
            }
            unsafe { libc::close(rfd) };
            return Err(e);
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let is_dir = unsafe { libc::fstat(fd, &mut st) } == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        let mut allowed = handled;
        if !is_dir {
            allowed &= LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;
        }
        let rule = PathBeneathAttr {
            allowed_access: allowed,
            parent_fd: fd,
        };
        let r = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                rfd,
                LANDLOCK_RULE_PATH_BENEATH,
                &rule as *const PathBeneathAttr,
                0u32,
            )
        };
        unsafe { libc::close(fd) };
        if r < 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(rfd) };
            return Err(e);
        }
    }
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        let e = io::Error::last_os_error();
        unsafe { libc::close(rfd) };
        return Err(e);
    }
    let r = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, rfd, 0u32) };
    let res = if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    };
    unsafe { libc::close(rfd) };
    res
}

// ---- seccomp --------------------------------------------------------------

const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);

fn seccomp_filter() -> Vec<libc::sock_filter> {
    #[cfg(target_arch = "x86_64")]
    let deny: Vec<u32> = {
        use libc::*;
        vec![
            SYS_ptrace as u32,
            SYS_process_vm_readv as u32,
            SYS_process_vm_writev as u32,
            SYS_kcmp as u32,
            SYS_bpf as u32,
            SYS_perf_event_open as u32,
            SYS_keyctl as u32,
            SYS_add_key as u32,
            SYS_request_key as u32,
            SYS_open_by_handle_at as u32,
            SYS_fanotify_init as u32,
            SYS_userfaultfd as u32,
            SYS_io_uring_setup as u32,
            SYS_io_uring_enter as u32,
            SYS_io_uring_register as u32,
        ]
    };
    #[cfg(not(target_arch = "x86_64"))]
    let deny: Vec<u32> = Vec::new();
    let mut v = Vec::with_capacity(2 + deny.len() * 2);
    // load syscall number (offset 0 of struct seccomp_data)
    v.push(libc::sock_filter {
        code: 0x20,
        jt: 0,
        jf: 0,
        k: 0,
    });
    for nr in deny {
        v.push(libc::sock_filter {
            code: 0x15,
            jt: 0,
            jf: 1,
            k: nr,
        }); // JEQ nr
        v.push(libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        });
    }
    v.push(libc::sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    v
}

fn apply_seccomp(filter: &[libc::sock_filter]) -> io::Result<()> {
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr() as *mut libc::sock_filter,
    };
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let r = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &prog as *const libc::sock_fprog,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_relay_args() {
        let a: Vec<String> = [
            "--socket",
            "/run/guard/proxy.sock",
            "--allow-write",
            "/tmp",
            "--",
            "echo",
            "hi",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let o = parse_args(&a).unwrap();
        assert_eq!(o.socket, "/run/guard/proxy.sock");
        assert_eq!(o.allow_write, vec!["/tmp"]);
        assert_eq!(o.command, vec!["echo", "hi"]);
        assert!(parse_args(&["--socket".to_string()]).is_err());
    }

    #[test]
    fn bpf_filter_ends_with_allow() {
        let f = seccomp_filter();
        let last = f.last().unwrap();
        assert_eq!(last.code, 0x06);
        assert_eq!(last.k, SECCOMP_RET_ALLOW);
    }
}
