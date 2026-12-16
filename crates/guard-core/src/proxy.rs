//! The network gate: an HTTP proxy on a Unix socket.
//!
//! CONNECT and plain HTTP are decided by host name (or address/CIDR) using the
//! policy. Before anything is resolved or sent, hostnames/URLs, headers, the
//! initial CONNECT bytes and request bodies are scanned for canary tokens
//! and real secret patterns. The proxy resolves names itself and refuses
//! loopback / private / link-local targets unless an exact literal allow entry
//! names them (local tests only), so a hostname cannot rebind or SSRF into
//! host services.
//!
//! For hosts listed in `[secrets.<name>] for = [...]`, the proxy opens TLS with
//! a certificate from its own per-session CA (trusted only inside the box) and
//! swaps the secret's stand-in for the real value in the request. All other
//! HTTPS traffic stays an opaque, address-checked tunnel.

use crate::policy::{Policy, Verdict, normalize_host};
use crate::secret_scan::{Finding, Scanner};
use crate::secrets::{SecretSet, StandinBlock};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType, date_time_ymd,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

const MAX_BODY: usize = 16 * 1024 * 1024;

/// Extra proxy configuration. The default has no secrets (pure CONNECT/HTTP
/// gate); `extra_roots_der` is for deterministic local TLS tests.
#[derive(Clone, Default)]
pub struct ProxyConfig {
    pub secrets: SecretSet,
    pub extra_roots_der: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionEvent {
    pub host: String,
    pub verdict: Verdict,
    pub rule: String,
}

pub struct ProxyHandle {
    pub path: PathBuf,
    pub ca_pem: String,
    pub ca_der: Vec<u8>,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

impl ProxyHandle {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.accept.take() {
            let _ = t.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Ca {
    issuer: Mutex<Issuer<'static, KeyPair>>,
    pem: String,
    der: Vec<u8>,
}

impl Ca {
    fn new() -> io::Result<Self> {
        let mut params = CertificateParams::new(Vec::<String>::new()).map_err(io_invalid)?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::OrganizationName, "guard");
        dn.push(DnType::CommonName, "guard local proxy CA");
        params.distinguished_name = dn;
        params.key_usages.push(KeyUsagePurpose::KeyCertSign);
        params.key_usages.push(KeyUsagePurpose::CrlSign);
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(2099, 1, 1);
        let key = KeyPair::generate().map_err(io_invalid)?;
        let cert = params.self_signed(&key).map_err(io_invalid)?;
        let pem = cert.pem();
        let der = cert.der().to_vec();
        let issuer = Issuer::new(params, key);
        Ok(Self {
            issuer: Mutex::new(issuer),
            pem,
            der,
        })
    }

    fn leaf(
        &self,
        host: &str,
    ) -> io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host.to_string());
        params.distinguished_name = dn;
        let san = match host.parse::<IpAddr>() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) => SanType::DnsName(
                host.to_string()
                    .try_into()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad host name"))?,
            ),
        };
        params.subject_alt_names = vec![san];
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(2099, 1, 1);
        let key = KeyPair::generate().map_err(io_invalid)?;
        let issuer = self
            .issuer
            .lock()
            .map_err(|_| io::Error::other("CA lock poisoned"))?;
        let cert = params.signed_by(&key, &issuer).map_err(io_invalid)?;
        let cert_der = cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        Ok((vec![cert_der], key_der))
    }
}

fn io_invalid<E: std::fmt::Display>(e: E) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

struct TlsState {
    ca: Ca,
    upstream: Arc<ClientConfig>,
    secrets: SecretSet,
}

fn build_upstream(extra_roots_der: &[Vec<u8>]) -> io::Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for der in extra_roots_der {
        roots
            .add(CertificateDer::from(der.clone()))
            .map_err(io_invalid)?;
    }
    let mut cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

fn write_ca_bundle(socket_path: &Path, ca_pem: &str) -> io::Result<PathBuf> {
    let parent = socket_path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path has no folder"))?;
    let bundle_path = parent.join("ca.pem");
    let mut bundle = String::new();
    for p in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ] {
        if let Ok(s) = fs::read_to_string(p)
            && !s.trim().is_empty()
        {
            bundle.push_str(&s);
            if !bundle.ends_with('\n') {
                bundle.push('\n');
            }
            break;
        }
    }
    bundle.push_str(ca_pem);
    if !bundle.ends_with('\n') {
        bundle.push('\n');
    }
    fs::write(&bundle_path, bundle)?;
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(&bundle_path, fs::Permissions::from_mode(0o644));
    Ok(bundle_path)
}

pub fn start(
    socket_path: &Path,
    policy: Policy,
    scanner: Scanner,
    events: Arc<Mutex<Vec<DecisionEvent>>>,
    config: ProxyConfig,
) -> io::Result<ProxyHandle> {
    let _ = std::fs::remove_file(socket_path);
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let ca = Ca::new()?;
    let ca_pem = ca.pem.clone();
    let ca_der = ca.der.clone();
    write_ca_bundle(socket_path, &ca_pem)?;
    let upstream = build_upstream(&config.extra_roots_der)?;
    let tls = Arc::new(TlsState {
        ca,
        upstream,
        secrets: config.secrets,
    });
    let listener = UnixListener::bind(socket_path)?;
    listener.set_nonblocking(true)?;
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600));
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let path = socket_path.to_path_buf();
    let accept = std::thread::spawn(move || {
        while !stop_thread.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let policy = policy.clone();
                    let scanner = scanner.clone();
                    let events = events.clone();
                    let tls = tls.clone();
                    std::thread::spawn(move || {
                        let _ = handle_client(stream, &policy, &scanner, &events, &tls);
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    });
    Ok(ProxyHandle {
        path,
        ca_pem,
        ca_der,
        stop,
        accept: Some(accept),
    })
}

fn handle_client(
    mut client: UnixStream,
    policy: &Policy,
    scanner: &Scanner,
    events: &Arc<Mutex<Vec<DecisionEvent>>>,
    tls: &TlsState,
) -> io::Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(60)))?;
    client.set_write_timeout(Some(Duration::from_secs(60)))?;
    let (head, rest) = read_headers(&mut client)?;
    let mut lines = head.split("\r\n");
    let Some(first) = lines.next() else {
        return write_response(&mut client, 400, "Bad Request", "empty request\n");
    };
    let mut parts = first.split_whitespace();
    let (Some(method), Some(target), Some(_version)) = (parts.next(), parts.next(), parts.next())
    else {
        return write_response(&mut client, 400, "Bad Request", "bad request line\n");
    };
    if method.eq_ignore_ascii_case("CONNECT") {
        return handle_connect(client, target, &head, &rest, policy, scanner, events, tls);
    }
    handle_http(
        client, method, target, &head, &rest, policy, scanner, events, tls,
    )
}

fn reject_secret<W: Write>(
    client: &mut W,
    events: &Arc<Mutex<Vec<DecisionEvent>>>,
    host_log: &str,
    finding: &Finding,
) -> io::Result<()> {
    let rule = finding.rule();
    record(events, host_log.to_string(), Verdict::Block, rule.clone());
    write_response(
        client,
        403,
        "Forbidden",
        &format!("blocked by guard: outgoing secret ({rule})\n"),
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_connect(
    mut client: UnixStream,
    target: &str,
    head: &str,
    rest: &[u8],
    policy: &Policy,
    scanner: &Scanner,
    events: &Arc<Mutex<Vec<DecisionEvent>>>,
    tls: &TlsState,
) -> io::Result<()> {
    let (host_raw, port) = match split_authority(target, 443) {
        Ok(v) => v,
        Err(e) => {
            record(
                events,
                "<invalid>".into(),
                Verdict::Block,
                "invalid-host".into(),
            );
            return write_response(&mut client, 400, "Bad Request", &format!("bad host: {e}\n"));
        }
    };
    let host_secret = scanner.scan_text(&host_raw);
    if let Some(f) = host_secret
        .clone()
        .or_else(|| scanner.scan_text(head))
        .or_else(|| scanner.scan_bytes(rest))
    {
        let log_host = if host_secret.is_some() {
            "<redacted>".to_string()
        } else {
            normalize_host(&host_raw).unwrap_or_else(|_| "<invalid>".into())
        };
        return reject_secret(&mut client, events, &log_host, &f);
    }
    let host = match normalize_host(&host_raw) {
        Ok(h) => h,
        Err(_) => {
            record(
                events,
                "<invalid>".into(),
                Verdict::Block,
                "invalid-host".into(),
            );
            return write_response(&mut client, 400, "Bad Request", "bad host\n");
        }
    };
    let dec = policy.decide_network(&host);
    if dec.verdict != Verdict::Allow {
        record(events, host.clone(), dec.verdict, dec.rule.clone());
        return write_response(
            &mut client,
            403,
            "Forbidden",
            &format!("blocked by guard: {host} ({})\n", dec.rule),
        );
    }
    let addrs = match checked_addrs(&host, port, policy) {
        Ok(a) => a,
        Err(e) => {
            record(events, host.clone(), Verdict::Block, e.rule.clone());
            return write_response(
                &mut client,
                403,
                "Forbidden",
                &format!("blocked by guard: {host} ({})\n", e.rule),
            );
        }
    };
    if tls.secrets.covers_host(&host) {
        return handle_connect_mitm(
            client,
            &host,
            port,
            &addrs,
            dec.rule.clone(),
            rest,
            scanner,
            events,
            tls,
        );
    }
    let upstream = match connect_any(&addrs) {
        Ok(s) => s,
        Err(e) => {
            record(events, host.clone(), Verdict::Allow, dec.rule.clone());
            return write_response(
                &mut client,
                502,
                "Bad Gateway",
                &format!("upstream {host}:{port}: {e}\n"),
            );
        }
    };
    record(events, host.clone(), Verdict::Allow, dec.rule.clone());
    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    if !rest.is_empty() {
        let mut up = upstream.try_clone()?;
        up.write_all(rest)?;
    }
    tunnel(client, upstream)
}

/// Terminate client TLS with guard's per-session CA, inspect/rewrite one HTTP
/// request (stand-in -> real secret for allowed hosts only), then re-seal it to
/// the upstream server with normal certificate verification.
#[allow(clippy::too_many_arguments)]
fn handle_connect_mitm(
    mut client: UnixStream,
    host: &str,
    port: u16,
    addrs: &[SocketAddr],
    allow_rule: String,
    rest: &[u8],
    scanner: &Scanner,
    events: &Arc<Mutex<Vec<DecisionEvent>>>,
    tls: &TlsState,
) -> io::Result<()> {
    let (certs, key) = tls.ca.leaf(host)?;
    let mut server_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(io_invalid)?;
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_cfg = Arc::new(server_cfg);
    let upstream_tcp = match connect_any(addrs) {
        Ok(s) => s,
        Err(e) => {
            record(events, host.to_string(), Verdict::Allow, allow_rule);
            return write_response(
                &mut client,
                502,
                "Bad Gateway",
                &format!("upstream {host}:{port}: {e}\n"),
            );
        }
    };
    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    client.flush()?;
    let server_conn =
        ServerConnection::new(server_cfg).map_err(|e| io::Error::other(e.to_string()))?;
    let sock = PrefixedStream::new(client, rest.to_vec());
    let mut down = StreamOwned::new(server_conn, sock);
    let (head, early) = read_headers(&mut down)?;
    let mut lines = head.split("\r\n");
    let Some(first) = lines.next() else {
        return write_response(&mut down, 400, "Bad Request", "empty request\n");
    };
    let mut parts = first.split_whitespace();
    let (Some(method), Some(target), Some(_version)) = (parts.next(), parts.next(), parts.next())
    else {
        return write_response(&mut down, 400, "Bad Request", "bad request line\n");
    };
    if method.eq_ignore_ascii_case("CONNECT") {
        return write_response(&mut down, 400, "Bad Request", "bad inner method\n");
    }
    if let Some(f) = scanner
        .scan_text(target)
        .or_else(|| scanner.scan_text(&head))
        .or_else(|| scanner.scan_bytes(&early))
    {
        return reject_secret(&mut down, events, host, &f);
    }
    let header_lines: Vec<&str> = head
        .split("\r\n")
        .skip(1)
        .filter(|l| !l.is_empty())
        .collect();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut expect_continue = false;
    let mut had_content_length = false;
    for line in &header_lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let lname = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match lname.as_str() {
            "content-length" => {
                had_content_length = true;
                content_length = match value.parse::<usize>() {
                    Ok(n) => Some(n),
                    Err(_) => {
                        record(
                            events,
                            host.to_string(),
                            Verdict::Block,
                            "bad-content-length".into(),
                        );
                        return write_response(
                            &mut down,
                            400,
                            "Bad Request",
                            "bad content-length\n",
                        );
                    }
                };
            }
            "transfer-encoding" if value.to_ascii_lowercase().contains("chunked") => {
                chunked = true;
            }
            "expect" if value.to_ascii_lowercase().contains("100-continue") => {
                expect_continue = true;
            }
            _ => {}
        }
    }
    if expect_continue {
        down.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        down.flush()?;
    }
    let body = match read_body(&mut down, &early, content_length, chunked) {
        Ok(b) => b,
        Err(BodyError::TooLarge) => {
            record(
                events,
                host.to_string(),
                Verdict::Block,
                "body-too-large".into(),
            );
            return write_response(
                &mut down,
                413,
                "Payload Too Large",
                "blocked by guard: request body too large to scan\n",
            );
        }
        Err(BodyError::Io) => {
            record(events, host.to_string(), Verdict::Block, "bad-body".into());
            return write_response(&mut down, 400, "Bad Request", "bad request body\n");
        }
    };
    if let Some(f) = scanner.scan_bytes(&body) {
        return reject_secret(&mut down, events, host, &f);
    }

    // Rewrite stand-ins. Real values exist only here in the proxy process.
    let mut swaps: Vec<String> = Vec::new();
    let target_rw = match tls.secrets.rewrite(host, target.as_bytes()) {
        Ok(r) => r,
        Err(block) => return reject_standin(&mut down, events, host, &block),
    };
    swaps.extend(target_rw.used);
    let mut rewritten_headers: Vec<Vec<u8>> = Vec::new();
    for line in &header_lines {
        if line_lower(line).starts_with("content-length:") {
            continue;
        }
        let rw = match tls.secrets.rewrite(host, line.as_bytes()) {
            Ok(r) => r,
            Err(block) => return reject_standin(&mut down, events, host, &block),
        };
        for u in rw.used {
            if !swaps.contains(&u) {
                swaps.push(u);
            }
        }
        rewritten_headers.push(rw.data);
    }
    let body_rw = match tls.secrets.rewrite(host, &body) {
        Ok(r) => r,
        Err(block) => return reject_standin(&mut down, events, host, &block),
    };
    for u in body_rw.used {
        if !swaps.contains(&u) {
            swaps.push(u);
        }
    }

    let mut out = Vec::new();
    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(&target_rw.data);
    out.extend_from_slice(b" HTTP/1.1\r\n");
    let mut saw_connection = false;
    for line in &rewritten_headers {
        let low = line_lower_bytes(line);
        if low.starts_with(b"proxy-connection:")
            || low.starts_with(b"proxy-authorization:")
            || low.starts_with(b"expect:")
            || low.starts_with(b"transfer-encoding:")
        {
            continue;
        }
        if low.starts_with(b"connection:") {
            saw_connection = true;
            out.extend_from_slice(b"Connection: close\r\n");
            continue;
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    if chunked || had_content_length || !body_rw.data.is_empty() {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body_rw.data.len()).as_bytes());
    }
    if !saw_connection {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&body_rw.data);

    let server_name = server_name_for(host)?;
    let client_conn = ClientConnection::new(tls.upstream.clone(), server_name)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let mut up = StreamOwned::new(client_conn, upstream_tcp);
    record(events, host.to_string(), Verdict::Allow, allow_rule.clone());
    if let Err(e) = up.write_all(&out).and_then(|_| up.flush()) {
        let _ = write_response(
            &mut down,
            502,
            "Bad Gateway",
            &format!("upstream TLS {host}:{port}: {e}\n"),
        );
        return Ok(());
    }
    for name in swaps {
        record(
            events,
            host.to_string(),
            Verdict::Allow,
            format!("secret-swap:{name}"),
        );
    }
    let _ = io::copy(&mut up, &mut down);
    down.conn.send_close_notify();
    let _ = down.flush();
    Ok(())
}

fn reject_standin<W: Write>(
    client: &mut W,
    events: &Arc<Mutex<Vec<DecisionEvent>>>,
    host: &str,
    block: &StandinBlock,
) -> io::Result<()> {
    let rule = format!("secret-standin:{}", block.name);
    record(events, host.to_string(), Verdict::Block, rule.clone());
    write_response(
        client,
        403,
        "Forbidden",
        &format!(
            "blocked by guard: secret placeholder for {} is not allowed for {}\n",
            block.name, host
        ),
    )
}

fn line_lower(line: &str) -> String {
    line.to_ascii_lowercase()
}

fn line_lower_bytes(line: &[u8]) -> Vec<u8> {
    line.iter().map(|b| b.to_ascii_lowercase()).collect()
}

fn server_name_for(host: &str) -> io::Result<ServerName<'static>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad upstream host name"))
}

struct PrefixedStream {
    inner: UnixStream,
    prefix: Vec<u8>,
    pos: usize,
}

impl PrefixedStream {
    fn new(inner: UnixStream, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }
}

impl Read for PrefixedStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

impl Write for PrefixedStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_http(
    mut client: UnixStream,
    method: &str,
    target: &str,
    head: &str,
    rest: &[u8],
    policy: &Policy,
    scanner: &Scanner,
    events: &Arc<Mutex<Vec<DecisionEvent>>>,
    tls: &TlsState,
) -> io::Result<()> {
    // Plain HTTP: absolute-form URI.
    let Some(rest_target) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("HTTP://"))
    else {
        return write_response(
            &mut client,
            400,
            "Bad Request",
            "guard proxy expects an http:// URL or CONNECT\n",
        );
    };
    let (authority, path) = match rest_target.find('/') {
        Some(i) => (&rest_target[..i], &rest_target[i..]),
        None => (rest_target, "/"),
    };
    let (host_raw, port) = match split_authority(authority, 80) {
        Ok(v) => v,
        Err(e) => {
            record(
                events,
                "<invalid>".into(),
                Verdict::Block,
                "invalid-host".into(),
            );
            return write_response(&mut client, 400, "Bad Request", &format!("bad host: {e}\n"));
        }
    };
    let host_secret = scanner.scan_text(&host_raw);
    if let Some(f) = host_secret
        .clone()
        .or_else(|| scanner.scan_text(head))
        .or_else(|| scanner.scan_bytes(rest))
    {
        let log_host = if host_secret.is_some() {
            "<redacted>".to_string()
        } else {
            normalize_host(&host_raw).unwrap_or_else(|_| "<invalid>".into())
        };
        return reject_secret(&mut client, events, &log_host, &f);
    }
    let host = match normalize_host(&host_raw) {
        Ok(h) => h,
        Err(_) => {
            record(
                events,
                "<invalid>".into(),
                Verdict::Block,
                "invalid-host".into(),
            );
            return write_response(&mut client, 400, "Bad Request", "bad host\n");
        }
    };
    let dec = policy.decide_network(&host);
    if dec.verdict != Verdict::Allow {
        record(events, host.clone(), dec.verdict, dec.rule.clone());
        return write_response(
            &mut client,
            403,
            "Forbidden",
            &format!("blocked by guard: {host} ({})\n", dec.rule),
        );
    }

    let addrs = match checked_addrs(&host, port, policy) {
        Ok(a) => a,
        Err(e) => {
            record(events, host.clone(), Verdict::Block, e.rule.clone());
            return write_response(
                &mut client,
                403,
                "Forbidden",
                &format!("blocked by guard: {host} ({})\n", e.rule),
            );
        }
    };

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut expect_continue = false;
    let header_lines: Vec<&str> = head
        .split("\r\n")
        .skip(1)
        .filter(|l| !l.is_empty())
        .collect();
    for line in &header_lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let lname = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match lname.as_str() {
            "content-length" => {
                content_length = match value.parse::<usize>() {
                    Ok(n) => Some(n),
                    Err(_) => {
                        record(
                            events,
                            host.clone(),
                            Verdict::Block,
                            "bad-content-length".into(),
                        );
                        return write_response(
                            &mut client,
                            400,
                            "Bad Request",
                            "bad content-length\n",
                        );
                    }
                };
            }
            "transfer-encoding" if value.to_ascii_lowercase().contains("chunked") => {
                chunked = true;
            }
            "expect" if value.to_ascii_lowercase().contains("100-continue") => {
                expect_continue = true;
            }
            _ => {}
        }
    }
    if expect_continue {
        client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
    }
    let body = match read_body(&mut client, rest, content_length, chunked) {
        Ok(b) => b,
        Err(BodyError::TooLarge) => {
            record(
                events,
                host.clone(),
                Verdict::Block,
                "body-too-large".into(),
            );
            return write_response(
                &mut client,
                413,
                "Payload Too Large",
                "blocked by guard: request body too large to scan\n",
            );
        }
        Err(BodyError::Io) => {
            record(events, host.clone(), Verdict::Block, "bad-body".into());
            return write_response(&mut client, 400, "Bad Request", "bad request body\n");
        }
    };
    if let Some(f) = scanner.scan_bytes(&body) {
        return reject_secret(&mut client, events, &host, &f);
    }
    if let Some(name) = tls
        .secrets
        .find_standin(head.as_bytes())
        .or_else(|| tls.secrets.find_standin(rest))
        .or_else(|| tls.secrets.find_standin(&body))
    {
        let rule = format!("secret-standin:{name}");
        record(events, host.clone(), Verdict::Block, rule);
        return write_response(
            &mut client,
            403,
            "Forbidden",
            &format!("blocked by guard: secret placeholder for {name} must use HTTPS\n"),
        );
    }

    let mut upstream = match connect_any(&addrs) {
        Ok(s) => s,
        Err(e) => {
            record(events, host.clone(), Verdict::Allow, dec.rule.clone());
            return write_response(
                &mut client,
                502,
                "Bad Gateway",
                &format!("upstream {host}:{port}: {e}\n"),
            );
        }
    };
    record(events, host.clone(), Verdict::Allow, dec.rule.clone());
    let mut out = format!("{method} {path} HTTP/1.1\r\n");
    let mut saw_connection = false;
    for line in header_lines {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
            continue;
        }
        if lower.starts_with("connection:") {
            saw_connection = true;
            out.push_str("Connection: close\r\n");
            continue;
        }
        if lower.starts_with("expect:") {
            continue;
        }
        if chunked && lower.starts_with("transfer-encoding:") {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    if chunked {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    if !saw_connection {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    upstream.write_all(out.as_bytes())?;
    if !body.is_empty() {
        upstream.write_all(&body)?;
    }
    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.shutdown(std::net::Shutdown::Write);
    Ok(())
}

#[derive(Debug)]
enum BodyError {
    TooLarge,
    Io,
}

fn read_body<R: Read>(
    client: &mut R,
    rest: &[u8],
    content_length: Option<usize>,
    chunked: bool,
) -> Result<Vec<u8>, BodyError> {
    if chunked {
        let mut r = PrefixReader {
            client,
            prefix: rest.to_vec(),
            pos: 0,
        };
        return read_chunked(&mut r);
    }
    match content_length {
        Some(n) => {
            if n > MAX_BODY {
                return Err(BodyError::TooLarge);
            }
            let mut body = Vec::with_capacity(n.min(1024 * 1024));
            let take = rest.len().min(n);
            body.extend_from_slice(&rest[..take]);
            while body.len() < n {
                let want = (n - body.len()).min(64 * 1024);
                let start = body.len();
                body.resize(start + want, 0);
                client
                    .read_exact(&mut body[start..])
                    .map_err(|_| BodyError::Io)?;
            }
            Ok(body)
        }
        None => Ok(Vec::new()),
    }
}

struct PrefixReader<'a, R> {
    client: &'a mut R,
    prefix: Vec<u8>,
    pos: usize,
}

impl<R: Read> Read for PrefixReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        self.client.read(buf)
    }
}

fn read_crlf_line<R: Read>(r: &mut PrefixReader<'_, R>) -> Result<String, BodyError> {
    let mut line = Vec::new();
    loop {
        let mut b = [0u8; 1];
        let n = r.read(&mut b).map_err(|_| BodyError::Io)?;
        if n == 0 {
            return Err(BodyError::Io);
        }
        line.push(b[0]);
        if line.len() > 1024 {
            return Err(BodyError::TooLarge);
        }
        if line.ends_with(b"\r\n") {
            break;
        }
    }
    String::from_utf8(line[..line.len() - 2].to_vec()).map_err(|_| BodyError::Io)
}

fn read_chunked<R: Read>(r: &mut PrefixReader<'_, R>) -> Result<Vec<u8>, BodyError> {
    let mut body = Vec::new();
    loop {
        let line = read_crlf_line(r)?;
        let size_str = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16).map_err(|_| BodyError::Io)?;
        if size == 0 {
            loop {
                let t = read_crlf_line(r)?;
                if t.is_empty() {
                    break;
                }
            }
            break;
        }
        if body.len() + size > MAX_BODY {
            return Err(BodyError::TooLarge);
        }
        let start = body.len();
        body.resize(start + size, 0);
        r.read_exact(&mut body[start..])
            .map_err(|_| BodyError::Io)?;
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf).map_err(|_| BodyError::Io)?;
        if crlf != *b"\r\n" {
            return Err(BodyError::Io);
        }
    }
    Ok(body)
}

fn record(events: &Arc<Mutex<Vec<DecisionEvent>>>, host: String, verdict: Verdict, rule: String) {
    if let Ok(mut v) = events.lock() {
        v.push(DecisionEvent {
            host,
            verdict,
            rule,
        });
    }
}

fn read_headers<R: Read>(s: &mut R) -> io::Result<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
            let rest = buf[pos + 4..].to_vec();
            return Ok((head, rest));
        }
        if buf.len() > 64 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "headers too large",
            ));
        }
        let n = s.read(&mut chunk)?;
        if n == 0 {
            if buf.is_empty() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty"));
            }
            let head = String::from_utf8_lossy(&buf).into_owned();
            return Ok((head, Vec::new()));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn write_response<W: Write>(s: &mut W, code: u16, reason: &str, body: &str) -> io::Result<()> {
    let msg = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(msg.as_bytes())?;
    let _ = s.flush();
    Ok(())
}

fn split_authority(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    let a = authority.trim();
    if a.is_empty() {
        return Err("empty authority".into());
    }
    if let Some(rest) = a.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err("unclosed IPv6 bracket".into());
        };
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(p) = after.strip_prefix(':') {
            p.parse().map_err(|_| "bad port".to_string())?
        } else {
            return Err("bad authority".into());
        };
        return Ok((host.to_string(), port));
    }
    match a.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => {
            let port: u16 = p.parse().map_err(|_| "bad port".to_string())?;
            Ok((h.to_string(), port))
        }
        _ => Ok((a.to_string(), default_port)),
    }
}

struct SsrfBlock {
    rule: String,
}

fn checked_addrs(host: &str, port: u16, policy: &Policy) -> Result<Vec<SocketAddr>, SsrfBlock> {
    let mut addrs: Vec<SocketAddr> = Vec::new();
    if let Ok(ip) = host.parse::<IpAddr>() {
        addrs.push(SocketAddr::new(ip, port));
    } else {
        let resolved = (host, port).to_socket_addrs().map_err(|e| SsrfBlock {
            rule: format!("dns:{e}"),
        })?;
        addrs.extend(resolved);
    }
    if addrs.is_empty() {
        return Err(SsrfBlock {
            rule: "dns:empty".into(),
        });
    }
    let explicit_local = host == "localhost" && policy.allowed_exact("localhost");
    for a in &addrs {
        if let Some(dec) = policy.decide_address(a.ip())
            && dec.verdict != Verdict::Allow
        {
            return Err(SsrfBlock { rule: dec.rule });
        }
        if is_private(a.ip()) {
            let explicit_ip = host.parse::<IpAddr>().is_ok() && policy.allowed_exact(host);
            if !explicit_local && !explicit_ip {
                return Err(SsrfBlock {
                    rule: "ssrf:private-target".into(),
                });
            }
        }
    }
    Ok(addrs)
}

fn connect_any(addrs: &[SocketAddr]) -> io::Result<TcpStream> {
    let mut last = None;
    for a in addrs {
        match TcpStream::connect_timeout(a, Duration::from_secs(10)) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("no address")))
}

pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private(IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x0064 && s[1] == 0xff9b)
        }
    }
}

fn tunnel(mut a: UnixStream, mut b: TcpStream) -> io::Result<()> {
    let mut a2 = a.try_clone()?;
    let mut b2 = b.try_clone()?;
    let t = std::thread::spawn(move || {
        let _ = io::copy(&mut a2, &mut b2);
        let _ = b2.shutdown(std::net::Shutdown::Write);
    });
    let _ = io::copy(&mut b, &mut a);
    let _ = a.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::net::TcpListener;
    use std::os::unix::net::UnixStream;

    fn test_policy(allow_local: bool) -> Policy {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("guard.toml");
        std::fs::write(
            &f,
            if allow_local {
                "[network]\nallow = [\"127.0.0.1\"]\n"
            } else {
                "[network]\nallow = [\"example.invalid\"]\n"
            },
        )
        .unwrap();
        Policy::load(Some(&f), None).unwrap()
    }

    #[test]
    fn allowed_connect_reaches_local_server_and_blocked_is_403() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("proxy.sock");
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut h = start(
            &sock,
            test_policy(true),
            Scanner::default(),
            events.clone(),
            ProxyConfig::default(),
        )
        .unwrap();

        // Local echo server.
        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = srv.accept() {
                let mut b = [0u8; 8];
                if let Ok(n) = s.read(&mut b) {
                    let _ = s.write_all(&b[..n]);
                }
            }
        });
        let mut c = UnixStream::connect(&sock).unwrap();
        write!(
            c,
            "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        )
        .unwrap();
        let mut r = std::io::BufReader::new(c.try_clone().unwrap());
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert!(line.starts_with("HTTP/1.1 200"), "{line}");
        loop {
            let mut l = String::new();
            r.read_line(&mut l).unwrap();
            if l == "\r\n" || l.is_empty() {
                break;
            }
        }
        c.write_all(b"hello").unwrap();
        let mut got = [0u8; 5];
        r.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hello");

        let mut c2 = UnixStream::connect(&sock).unwrap();
        write!(c2, "CONNECT evil.example:443 HTTP/1.1\r\n\r\n").unwrap();
        let mut s = String::new();
        c2.read_to_string(&mut s).unwrap();
        assert!(s.starts_with("HTTP/1.1 403"), "{s}");
        assert!(s.contains("default:block"), "{s}");

        h.stop();
        let evs = events.lock().unwrap();
        assert!(
            evs.iter()
                .any(|e| e.host == "127.0.0.1" && e.verdict == Verdict::Allow)
        );
        assert!(
            evs.iter()
                .any(|e| e.host == "evil.example" && e.verdict == Verdict::Block)
        );
    }

    #[test]
    fn private_hostname_is_blocked_even_if_allowlisted_by_name() {
        let p = test_policy(false);
        let e = checked_addrs("localhost", 80, &p).unwrap_err();
        assert_eq!(e.rule, "ssrf:private-target");
    }

    #[test]
    fn plain_http_is_forwarded_and_rewritten() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("proxy.sock");
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut h = start(
            &sock,
            test_policy(true),
            Scanner::default(),
            events,
            ProxyConfig::default(),
        )
        .unwrap();
        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = srv.accept() {
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                assert!(req.starts_with("GET /hello HTTP/1.1"), "{req}");
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        let mut c = UnixStream::connect(&sock).unwrap();
        write!(
            c,
            "GET http://127.0.0.1:{port}/hello HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Connection: keep-alive\r\n\r\n"
        )
        .unwrap();
        let mut s = String::new();
        c.read_to_string(&mut s).unwrap();
        assert!(s.starts_with("HTTP/1.1 200 OK"), "{s}");
        assert!(s.ends_with("ok"), "{s}");
        h.stop();
    }

    #[test]
    fn secrets_and_canaries_are_blocked_before_the_server_and_never_logged() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("proxy.sock");
        let events = Arc::new(Mutex::new(Vec::new()));
        let canary = "guard-canary-0123456789abcdef0123456789abcdef";
        let scanner = Scanner::new(&[canary.into()]);
        let mut h = start(
            &sock,
            Policy::loopback_only(),
            scanner,
            events.clone(),
            ProxyConfig::default(),
        )
        .unwrap();
        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        srv.set_nonblocking(true).unwrap();
        let port = srv.local_addr().unwrap().port();
        let hits = Arc::new(Mutex::new(Vec::<String>::new()));
        let hits2 = hits.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let t = std::thread::spawn(move || {
            while !stop2.load(Ordering::SeqCst) {
                match srv.accept() {
                    Ok((mut s, _)) => {
                        let mut buf = [0u8; 4096];
                        let n = s.read(&mut buf).unwrap_or(0);
                        if let Ok(mut v) = hits2.lock() {
                            v.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                        }
                        let _ = s.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        );
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let request = |req: &str| -> String {
            let mut c = UnixStream::connect(&sock).unwrap();
            c.write_all(req.as_bytes()).unwrap();
            let mut s = String::new();
            let _ = c.read_to_string(&mut s);
            s
        };
        // Harmless request goes through.
        let ok = request(&format!(
            "GET http://127.0.0.1:{port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        ));
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        // Secret in query string, percent-encoded secret, canary in header/body/URL,
        // and canary in a hostname are all blocked.
        let cases = [
            format!(
                "GET http://127.0.0.1:{port}/leak?key=AKIAIOSFODNN7EXAMPLE HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            ),
            format!(
                "GET http://127.0.0.1:{port}/leak?key=AKIA%49OSFODNN7EXAMPLE HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            ),
            format!(
                "POST http://127.0.0.1:{port}/upload HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {}\r\n\r\n{canary}",
                canary.len()
            ),
            format!("CONNECT {canary}.collector.invalid:443 HTTP/1.1\r\n\r\n"),
            format!(
                "GET http://127.0.0.1:{port}/leak HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Token: ghp_0123456789abcdefghijklmnopqrstuvwxyz012345\r\n\r\n"
            ),
        ];
        for req in &cases {
            let resp = request(req);
            assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
            assert!(resp.contains("outgoing secret"), "{resp}");
        }
        stop.store(true, Ordering::SeqCst);
        t.join().unwrap();
        h.stop();
        let hits = hits.lock().unwrap();
        assert_eq!(
            hits.len(),
            1,
            "only the harmless request reached the server"
        );
        assert!(hits[0].contains("/ok"));
        assert!(
            hits.iter()
                .all(|h| !h.contains(canary) && !h.contains("AKIA"))
        );
        let evs = events.lock().unwrap();
        assert!(evs.iter().any(|e| e.rule == "secret:aws-access-key"));
        assert!(evs.iter().any(|e| e.rule == "theft:canary"));
        assert!(evs.iter().any(|e| e.rule == "secret:github-token"));
        assert!(
            evs.iter()
                .all(|e| !e.host.contains(canary) && !e.host.contains("AKIA"))
        );
        assert!(evs.iter().any(|e| e.host == "<redacted>"));
        assert!(
            evs.iter()
                .all(|e| !e.rule.contains("AKIA") && !e.rule.contains(canary))
        );
    }

    #[test]
    fn address_block_rule_overrides_host_allow() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("guard.toml");
        std::fs::write(
            &f,
            "[network]\nallow = [\"127.0.0.1\"]\nblock = [\"127.0.0.0/8\"]\n",
        )
        .unwrap();
        let p = Policy::load(Some(&f), None).unwrap();
        assert_eq!(p.decide_network("127.0.0.1").verdict, Verdict::Block);
        let e = checked_addrs("127.0.0.1", 80, &p).unwrap_err();
        assert_eq!(e.rule, "block:127.0.0.0/8");
    }

    fn upstream_tls_material() -> (Vec<u8>, Arc<ServerConfig>) {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages.push(KeyUsagePurpose::KeyCertSign);
        ca_params.key_usages.push(KeyUsagePurpose::CrlSign);
        ca_params.not_before = date_time_ymd(2020, 1, 1);
        ca_params.not_after = date_time_ymd(2099, 1, 1);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_der = ca_cert.der().to_vec();
        let issuer = Issuer::new(ca_params, ca_key);
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(2099, 1, 1);
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &issuer).unwrap();
        let certs = vec![cert.der().clone()];
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let mut cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key_der)
            .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        (ca_der, Arc::new(cfg))
    }

    fn connect_tunnel(sock: &Path, port: u16) -> UnixStream {
        let mut c = UnixStream::connect(sock).unwrap();
        write!(
            c,
            "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        )
        .unwrap();
        let (head, _) = read_headers(&mut c).unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        c
    }

    fn client_tls(
        stream: UnixStream,
        proxy_ca_der: Vec<u8>,
    ) -> StreamOwned<ClientConnection, UnixStream> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(proxy_ca_der)).unwrap();
        let mut cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let name = ServerName::IpAddress("127.0.0.1".parse::<IpAddr>().unwrap().into());
        let conn = ClientConnection::new(Arc::new(cfg), name).unwrap();
        StreamOwned::new(conn, stream)
    }

    #[test]
    fn https_secret_swap_replaces_standin_only_for_allowed_host() {
        let (upstream_ca, server_cfg) = upstream_tls_material();
        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (tcp, _) = srv.accept().unwrap();
            let conn = ServerConnection::new(server_cfg).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let (head, early) = read_headers(&mut tls).unwrap();
            let cl = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .and_then(|v| v.trim().parse::<usize>().ok());
            let body = read_body(&mut tls, &early, cl, false).unwrap();
            let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            tls.write_all(response).unwrap();
            tls.flush().unwrap();
            (head, body)
        });

        let real = "ghp_REAL_SWAP_SECRET_0123456789abcdef";
        let secrets = SecretSet::from_parts(vec![(
            "github".into(),
            real.into(),
            vec!["127.0.0.1".into()],
        )])
        .unwrap();
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("proxy.sock");
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut h = start(
            &sock,
            test_policy(true),
            Scanner::default(),
            events.clone(),
            ProxyConfig {
                secrets,
                extra_roots_der: vec![upstream_ca],
            },
        )
        .unwrap();
        let tunnel = connect_tunnel(&sock, port);
        let mut tls = client_tls(tunnel, h.ca_der.clone());
        let body = format!(
            "{{\"token\":\"GUARD_SECRET_github\",\"pad\":\"{}\"}}",
            "x".repeat(32)
        );
        let req = format!(
            "POST /v1/echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer GUARD_SECRET_github\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        tls.write_all(req.as_bytes()).unwrap();
        tls.flush().unwrap();
        let mut resp = String::new();
        tls.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.ends_with("ok"), "{resp}");

        let (head, got_body) = server.join().unwrap();
        let head_s = String::from_utf8_lossy(head.as_bytes());
        assert!(
            head_s.contains(&format!("Authorization: Bearer {real}")),
            "{head_s}"
        );
        assert!(!head_s.contains("GUARD_SECRET"), "{head_s}");
        let body_s = String::from_utf8_lossy(&got_body);
        assert!(body_s.contains(real), "{body_s}");
        assert!(!body_s.contains("GUARD_SECRET_github"), "{body_s}");
        // Content-Length was recomputed for the longer real secret.
        assert!(
            head_s.contains(&format!("Content-Length: {}", got_body.len())),
            "{head_s}"
        );
        // The CA PEM bundle written for the box includes the guard CA.
        let bundle = std::fs::read_to_string(d.path().join("ca.pem")).unwrap();
        assert!(bundle.contains(&h.ca_pem));
        h.stop();
        let evs = events.lock().unwrap();
        assert!(
            evs.iter()
                .any(|e| e.rule == "secret-swap:github" && e.verdict == Verdict::Allow)
        );
        for e in evs.iter() {
            assert!(
                !e.host.contains(real) && !e.rule.contains(real),
                "record leaked secret"
            );
        }
    }

    #[test]
    fn https_blocks_standin_for_wrong_host_and_canary_before_upstream() {
        let (upstream_ca, _server_cfg) = upstream_tls_material();
        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen2 = seen.clone();
        let server = std::thread::spawn(move || {
            srv.set_nonblocking(true).unwrap();
            while !stop2.load(Ordering::SeqCst) {
                match srv.accept() {
                    Ok((tcp, _)) => {
                        let _ = tcp.set_read_timeout(Some(Duration::from_millis(80)));
                        let mut buf = [0u8; 2048];
                        let n = (&tcp).read(&mut buf).unwrap_or(0);
                        if n > 0 {
                            seen2
                                .lock()
                                .unwrap()
                                .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let canary = "guard-canary-0123456789abcdef0123456789abcdef";
        let real = "ghp_REAL_SWAP_SECRET_0123456789abcdef";
        let secrets = SecretSet::from_parts(vec![
            ("github".into(), real.into(), vec!["127.0.0.1".into()]),
            (
                "other".into(),
                "OTHER-REAL-SECRET".into(),
                vec!["api.example.invalid".into()],
            ),
        ])
        .unwrap();
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("proxy.sock");
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut h = start(
            &sock,
            test_policy(true),
            Scanner::new(&[canary.into()]),
            events.clone(),
            ProxyConfig {
                secrets,
                extra_roots_der: vec![upstream_ca],
            },
        )
        .unwrap();

        // Stand-in for a secret whose `for` does not include this host: 403.
        let tunnel = connect_tunnel(&sock, port);
        let mut tls = client_tls(tunnel, h.ca_der.clone());
        let req = format!(
            "GET /wrong HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Key: GUARD_SECRET_other\r\n\r\n"
        );
        tls.write_all(req.as_bytes()).unwrap();
        tls.flush().unwrap();
        let mut resp = String::new();
        let _ = tls.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
        assert!(resp.contains("not allowed"), "{resp}");
        assert!(!resp.contains("OTHER-REAL-SECRET"), "{resp}");

        // Canary in body is blocked before the stand-in swap/upstream request.
        let tunnel = connect_tunnel(&sock, port);
        let mut tls = client_tls(tunnel, h.ca_der.clone());
        let body = format!("{{\"key\":\"GUARD_SECRET_github\",\"leak\":\"{canary}\"}}");
        let req = format!(
            "POST /leak HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        tls.write_all(req.as_bytes()).unwrap();
        tls.flush().unwrap();
        let mut resp = String::new();
        let _ = tls.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
        assert!(resp.contains("outgoing secret"), "{resp}");

        // Plain HTTP with a stand-in is refused (must use HTTPS).
        let mut c = UnixStream::connect(&sock).unwrap();
        let req = format!(
            "GET http://127.0.0.1:{port}/plain HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Key: GUARD_SECRET_github\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = c.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
        assert!(resp.contains("must use HTTPS"), "{resp}");

        std::thread::sleep(Duration::from_millis(120));
        stop.store(true, Ordering::SeqCst);
        server.join().unwrap();
        h.stop();
        let seen = seen.lock().unwrap();
        for s in seen.iter() {
            assert!(
                !s.contains("GUARD_SECRET"),
                "stand-in reached upstream: {s}"
            );
            assert!(!s.contains(canary), "canary reached upstream: {s}");
            assert!(!s.contains(real), "real secret reached upstream: {s}");
            assert!(
                !s.contains("OTHER-REAL-SECRET"),
                "wrong secret reached upstream: {s}"
            );
        }
        let evs = events.lock().unwrap();
        assert!(evs.iter().any(|e| e.rule == "secret-standin:other"));
        assert!(evs.iter().any(|e| e.rule == "secret-standin:github"));
        assert!(evs.iter().any(|e| e.rule == "theft:canary"));
        for e in evs.iter() {
            let blob = format!("{} {} {}", e.host, e.rule, e.verdict.as_str());
            assert!(
                !blob.contains(real)
                    && !blob.contains("OTHER-REAL-SECRET")
                    && !blob.contains(canary),
                "record leaked: {blob}"
            );
        }
    }
}
