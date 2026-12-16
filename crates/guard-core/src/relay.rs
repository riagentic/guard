//! The helper inside the box: brings loopback up, listens on
//! 127.0.0.1:<port>, forwards to the proxy Unix socket, starts the agent
//! with Landlock, seccomp and resource limits, and supervises it.

use crate::approval::{self, Answer};
use crate::command;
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
    pub approve_socket: Option<String>,
    pub allow_write: Vec<String>,
    pub command: Vec<String>,
}

pub fn parse_args(args: &[String]) -> Result<RelayOptions, String> {
    let mut socket = None;
    let mut approve_socket = None;
    let mut allow_write = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => {
                i += 1;
                socket = args.get(i).cloned();
            }
            "--approve-socket" => {
                i += 1;
                approve_socket = args.get(i).cloned();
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
                    approve_socket,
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
                    let _ = stream.set_nonblocking(false);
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
    // Intercept execve/execveat so risky commands go through the host's
    // approval question before they can run. The filter is installed on this
    // thread before the child is forked; the listener stays in the relay.
    let listener = match install_exec_notifier() {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("guard relay: approval gate unavailable (fail closed): {e}");
            return 1;
        }
    };
    let (notifier, wake_fd) = match spawn_exec_notifier(listener, opts.approve_socket.clone()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("guard relay: approval gate thread: {e} (fail closed)");
            return 1;
        }
    };

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            stop_notifier(wake_fd, notifier);
            eprintln!("guard relay: cannot start {}: {e}", opts.command[0]);
            return 127;
        }
    };
    let status = match child.wait() {
        Ok(s) => s,
        Err(e) => {
            stop_notifier(wake_fd, notifier);
            eprintln!("guard relay: wait: {e}");
            return 1;
        }
    };
    stop_notifier(wake_fd, notifier);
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

// ---- Exec approval gate (seccomp user notification) ------------------------

const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
const SECCOMP_FILTER_FLAG_NEW_LISTENER: libc::c_ulong = 1 << 3;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct SeccompData {
    nr: i32,
    arch: u32,
    instruction_pointer: u64,
    args: [u64; 6],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SeccompNotif {
    id: u64,
    pid: u32,
    flags: u32,
    data: SeccompData,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SeccompNotifResp {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}

const fn ioc(dir: u64, ty: u8, nr: u8, size: usize) -> u64 {
    (dir << 30) | ((size as u64) << 16) | ((ty as u64) << 8) | nr as u64
}

const SECCOMP_IOCTL_NOTIF_RECV: u64 = ioc(3, b'!', 0, std::mem::size_of::<SeccompNotif>());
const SECCOMP_IOCTL_NOTIF_SEND: u64 = ioc(3, b'!', 1, std::mem::size_of::<SeccompNotifResp>());

fn exec_notify_filter() -> Vec<libc::sock_filter> {
    #[cfg(target_arch = "x86_64")]
    let (execve, execveat) = (libc::SYS_execve as u32, libc::SYS_execveat as u32);
    #[cfg(not(target_arch = "x86_64"))]
    let (execve, execveat) = (0u32, 0u32);
    let ret = |k: u32| libc::sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k,
    };
    let jeq = |k: u32, jt: u8, jf: u8| libc::sock_filter {
        code: 0x15,
        jt,
        jf,
        k,
    };
    vec![
        libc::sock_filter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 0,
        },
        jeq(execve, 0, 1),
        ret(SECCOMP_RET_USER_NOTIF),
        jeq(execveat, 0, 1),
        ret(SECCOMP_RET_USER_NOTIF),
        ret(SECCOMP_RET_ALLOW),
    ]
}

fn install_exec_notifier() -> io::Result<i32> {
    let filter = exec_notify_filter();
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr() as *mut libc::sock_filter,
    };
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let r = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &prog as *const libc::sock_fprog,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(r as i32)
}

fn spawn_exec_notifier(
    listener: i32,
    approve_socket: Option<String>,
) -> io::Result<(std::thread::JoinHandle<()>, i32)> {
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let (read_fd, write_fd) = (fds[0], fds[1]);
    let handle = std::thread::spawn(move || {
        let mut initial = true;
        loop {
            let mut pfds = [
                libc::pollfd {
                    fd: listener,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: read_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let pr = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
            if pr < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if pfds[1].revents != 0 {
                break;
            }
            if pfds[0].revents == 0 {
                continue;
            }
            let mut req: SeccompNotif = unsafe { std::mem::zeroed() };
            let r = unsafe {
                libc::ioctl(
                    listener,
                    SECCOMP_IOCTL_NOTIF_RECV as libc::c_ulong,
                    &mut req,
                )
            };
            if r < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if e.raw_os_error() == Some(libc::ENOENT) {
                    continue;
                }
                break;
            }
            let allow = if initial {
                initial = false;
                true
            } else {
                exec_allowed(&req, approve_socket.as_deref())
            };
            let resp = if allow {
                SeccompNotifResp {
                    id: req.id,
                    val: 0,
                    error: 0,
                    flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE,
                }
            } else {
                SeccompNotifResp {
                    id: req.id,
                    val: 0,
                    error: -libc::EPERM,
                    flags: 0,
                }
            };
            unsafe {
                libc::ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND as libc::c_ulong, &resp);
            }
        }
        unsafe {
            libc::close(listener);
            libc::close(read_fd);
        }
    });
    Ok((handle, write_fd))
}

/// Wake the notifier thread and wait for it to close the listener.
fn stop_notifier(wake_fd: i32, handle: std::thread::JoinHandle<()>) {
    let byte = [1u8];
    unsafe {
        let _ = libc::write(wake_fd, byte.as_ptr() as *const libc::c_void, 1);
        libc::close(wake_fd);
    }
    let _ = handle.join();
}

fn exec_allowed(req: &SeccompNotif, approve_socket: Option<&str>) -> bool {
    let argv = read_argv(req.pid, req.data.args[1]);
    let argv = if argv.is_empty() {
        read_cstring(req.pid, req.data.args[0])
            .map(|s| vec![s])
            .unwrap_or_default()
    } else {
        argv
    };
    let Some(q) = command::check(&argv) else {
        return true;
    };
    let Some(sock) = approve_socket else {
        return false;
    };
    approval::ask_over_socket(std::path::Path::new(sock), &q) != Answer::Never
}

fn read_argv(pid: u32, argv_ptr: u64) -> Vec<String> {
    if argv_ptr == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for i in 0..64u64 {
        let Some(ptr) = read_u64(pid, argv_ptr.saturating_add(i * 8)) else {
            break;
        };
        if ptr == 0 {
            break;
        }
        let Some(s) = read_cstring(pid, ptr) else {
            break;
        };
        out.push(s);
    }
    out
}

fn read_u64(pid: u32, addr: u64) -> Option<u64> {
    let mut buf = [0u8; 8];
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: 8,
    };
    let remote = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: 8,
    };
    let n = unsafe { libc::process_vm_readv(pid as i32, &local, 1, &remote, 1, 0) };
    if n != 8 {
        return None;
    }
    Some(u64::from_ne_bytes(buf))
}

fn read_cstring(pid: u32, addr: u64) -> Option<String> {
    let mut out = Vec::new();
    let mut off = 0u64;
    while out.len() < 4096 {
        let mut buf = [0u8; 256];
        let local = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let remote = libc::iovec {
            iov_base: addr.saturating_add(off) as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let n = unsafe { libc::process_vm_readv(pid as i32, &local, 1, &remote, 1, 0) };
        if n <= 0 {
            return None;
        }
        let n = n as usize;
        if let Some(pos) = buf[..n].iter().position(|b| *b == 0) {
            out.extend_from_slice(&buf[..pos]);
            return Some(String::from_utf8_lossy(&out).into_owned());
        }
        out.extend_from_slice(&buf[..n]);
        off += n as u64;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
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
        let a2: Vec<String> = [
            "--socket",
            "/run/guard/proxy.sock",
            "--approve-socket",
            "/run/guard/approve.sock",
            "--",
            "true",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            parse_args(&a2).unwrap().approve_socket.as_deref(),
            Some("/run/guard/approve.sock")
        );
    }

    #[test]
    fn bpf_filter_ends_with_allow() {
        let f = seccomp_filter();
        let last = f.last().unwrap();
        assert_eq!(last.code, 0x06);
        assert_eq!(last.k, SECCOMP_RET_ALLOW);
    }
}
