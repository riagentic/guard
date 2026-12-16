//! Approve from a phone: a small HTTPS page served while a guarded session
//! runs. The login code is printed on the computer; the page uses a fresh
//! self-signed certificate, an HttpOnly SameSite=Strict session cookie and a
//! per-question form token. No answer within the ask timeout means **never**
//! (fail closed).

use crate::approval::{ASK_TIMEOUT, Answer, Approver, Question};
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const MAX_CONNECTIONS: usize = 32;
const LOGIN_MAX_FAILS: u32 = 5;
const LOGIN_BLOCK: Duration = Duration::from_secs(30);

pub struct PhoneInfo {
    pub listen: SocketAddr,
    pub urls: Vec<String>,
    pub code: String,
}

impl PhoneInfo {
    pub fn banner(&self) -> String {
        format!(
            "guard: approve from your phone: {}\n  login code: {} (self-signed certificate: accept the browser warning; page stops when guard exits)",
            self.urls.join(" or "),
            self.code
        )
    }
}

enum PendingKind {
    Question { q: Question, repeats: u32 },
    Confirm { q: Question },
}

struct Pending {
    id: String,
    kind: PendingKind,
    answer: Option<Answer>,
    confirm: Option<bool>,
    resolved: bool,
}

#[derive(Default)]
struct LoginAttempts {
    fails: u32,
    blocked_until: Option<Instant>,
}

struct Shared {
    code: String,
    timeout: Duration,
    pending: Mutex<Option<Pending>>,
    cv: Condvar,
    sessions: Mutex<HashSet<String>>,
    logins: Mutex<HashMap<IpAddr, LoginAttempts>>,
    stop: AtomicBool,
}

impl Shared {
    fn login_allowed(&self, ip: IpAddr) -> bool {
        let map = self.logins.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(&ip).and_then(|a| a.blocked_until) {
            Some(until) => Instant::now() >= until,
            None => true,
        }
    }

    fn login_failed(&self, ip: IpAddr) {
        let mut map = self.logins.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(ip).or_default();
        if entry.blocked_until.is_some_and(|u| Instant::now() >= u) {
            entry.blocked_until = None;
            entry.fails = 0;
        }
        entry.fails = entry.fails.saturating_add(1);
        if entry.fails >= LOGIN_MAX_FAILS {
            entry.fails = 0;
            entry.blocked_until = Some(Instant::now() + LOGIN_BLOCK);
        }
    }

    fn login_ok(&self, ip: IpAddr) {
        self.logins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&ip);
    }

    fn authed(&self, req: &Request) -> bool {
        let Some(cookie) = req.headers.get("cookie") else {
            return false;
        };
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        cookie.split(';').any(|part| {
            part.trim()
                .split_once('=')
                .is_some_and(|(k, v)| k == "guard_phone" && sessions.contains(v))
        })
    }
}

pub struct PhoneApprover {
    shared: Arc<Shared>,
    handle: Mutex<Option<JoinHandle<()>>>,
    info: PhoneInfo,
    #[cfg(test)]
    cert_der: rustls::pki_types::CertificateDer<'static>,
}

impl PhoneApprover {
    pub fn start(listen: &str) -> Result<Self, String> {
        Self::start_with_timeout(listen, ASK_TIMEOUT)
    }

    fn start_with_timeout(listen: &str, timeout: Duration) -> Result<Self, String> {
        let addr: SocketAddr = listen
            .trim()
            .parse()
            .map_err(|_| format!("approvals.phone must be an IP:port address, got \"{listen}\""))?;
        let listener = TcpListener::bind(addr)
            .map_err(|e| format!("cannot listen for phone approvals on {addr}: {e}"))?;
        let local = listener
            .local_addr()
            .map_err(|e| format!("cannot read phone approval address: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("cannot configure phone approval listener: {e}"))?;
        let code = login_code().map_err(|e| format!("cannot generate login code: {e}"))?;
        let urls = phone_urls(local);
        let sans = certificate_names(local);
        let generated = generate_simple_self_signed(sans)
            .map_err(|e| format!("cannot make phone approval certificate: {e}"))?;
        let cert_der = generated.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            generated.signing_key.serialize_der(),
        ));
        let mut server_cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key)
            .map_err(|e| format!("cannot configure phone approval TLS: {e}"))?;
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server_cfg = Arc::new(server_cfg);
        let shared = Arc::new(Shared {
            code: code.clone(),
            timeout,
            pending: Mutex::new(None),
            cv: Condvar::new(),
            sessions: Mutex::new(HashSet::new()),
            logins: Mutex::new(HashMap::new()),
            stop: AtomicBool::new(false),
        });
        let thread_shared = shared.clone();
        let handle = std::thread::spawn(move || accept_loop(listener, thread_shared, server_cfg));
        Ok(Self {
            shared,
            handle: Mutex::new(Some(handle)),
            info: PhoneInfo {
                listen: local,
                urls,
                code,
            },
            #[cfg(test)]
            cert_der,
        })
    }

    pub fn info(&self) -> &PhoneInfo {
        &self.info
    }

    pub fn banner(&self) -> String {
        self.info.banner()
    }

    fn ask_answer(&self, q: &Question, repeats: u32) -> Option<Answer> {
        let id = random_hex(12).ok()?;
        {
            let mut slot = self
                .shared
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if slot.is_some() {
                return None;
            }
            *slot = Some(Pending {
                id: id.clone(),
                kind: PendingKind::Question {
                    q: q.clone(),
                    repeats,
                },
                answer: None,
                confirm: None,
                resolved: false,
            });
        }
        let deadline = Instant::now() + self.shared.timeout;
        let mut slot = self
            .shared
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        loop {
            if self.shared.stop.load(Ordering::SeqCst) {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let left = deadline - now;
            match self.shared.cv.wait_timeout(slot, left) {
                Ok((guard, _)) => slot = guard,
                Err(e) => slot = e.into_inner().0,
            }
            match slot.as_ref() {
                Some(p) if p.id == id && p.resolved => {
                    let answer = p.answer;
                    *slot = None;
                    return answer;
                }
                Some(p) if p.id != id => {
                    *slot = None;
                    return None;
                }
                Some(_) => {}
                None => return None,
            }
        }
        if slot.as_ref().is_some_and(|p| p.id == id) {
            *slot = None;
        }
        None
    }

    fn ask_confirm(&self, q: &Question) -> bool {
        let Ok(id) = random_hex(12) else {
            return false;
        };
        {
            let mut slot = self
                .shared
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if slot.is_some() {
                return false;
            }
            *slot = Some(Pending {
                id: id.clone(),
                kind: PendingKind::Confirm { q: q.clone() },
                answer: None,
                confirm: None,
                resolved: false,
            });
        }
        let deadline = Instant::now() + self.shared.timeout;
        let mut slot = self
            .shared
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        loop {
            if self.shared.stop.load(Ordering::SeqCst) {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let left = deadline - now;
            match self.shared.cv.wait_timeout(slot, left) {
                Ok((guard, _)) => slot = guard,
                Err(e) => slot = e.into_inner().0,
            }
            match slot.as_ref() {
                Some(p) if p.id == id && p.resolved => {
                    let answer = p.confirm.unwrap_or(false);
                    *slot = None;
                    return answer;
                }
                Some(p) if p.id != id => {
                    *slot = None;
                    return false;
                }
                Some(_) => {}
                None => return false,
            }
        }
        if slot.as_ref().is_some_and(|p| p.id == id) {
            *slot = None;
        }
        false
    }
}

impl Approver for PhoneApprover {
    fn answer(&self, q: &Question, repeats: u32) -> Answer {
        self.ask_answer(q, repeats).unwrap_or(Answer::Never)
    }

    fn confirm_rule(&self, q: &Question) -> bool {
        self.ask_confirm(q)
    }
}

impl Drop for PhoneApprover {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        self.shared.cv.notify_all();
        if let Ok(mut h) = self.handle.lock()
            && let Some(h) = h.take()
        {
            let _ = h.join();
        }
    }
}

fn accept_loop(listener: TcpListener, shared: Arc<Shared>, cfg: Arc<ServerConfig>) {
    let active = Arc::new(AtomicUsize::new(0));
    while !shared.stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, peer)) => {
                let _ = stream.set_nonblocking(false);
                if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    active.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                let shared = shared.clone();
                let cfg = cfg.clone();
                let active = active.clone();
                std::thread::spawn(move || {
                    let _ = handle_connection(stream, peer, &shared, cfg);
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

fn handle_connection(
    stream: TcpStream,
    peer: SocketAddr,
    shared: &Shared,
    cfg: Arc<ServerConfig>,
) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let conn = ServerConnection::new(cfg).map_err(|e| io::Error::other(e.to_string()))?;
    let mut tls = StreamOwned::new(conn, stream);
    let Some(req) = read_request(&mut tls)? else {
        return Ok(());
    };
    let resp = route(&req, peer.ip(), shared);
    write_response(&mut tls, &resp)?;
    tls.conn.send_close_notify();
    let _ = tls.flush();
    Ok(())
}

struct Request {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct Response {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: String,
}

impl Response {
    fn html(status: u16, reason: &'static str, body: String) -> Self {
        Self {
            status,
            reason,
            headers: vec![("Content-Type".into(), "text/html; charset=utf-8".into())],
            body,
        }
    }
}

fn read_request(stream: &mut impl Read) -> io::Result<Option<Request>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_bytes(&buf, b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 16 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request headers too large",
            ));
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]);
    let mut lines = head.split("\r\n");
    let first = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty request"))?;
    let mut parts = first.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing path"))?;
    let path = target.split('?').next().unwrap_or("/").to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let cl = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if cl > 8192 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request body too large",
        ));
    }
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < cl {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
        if body.len() > 8192 + 16 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request body too large",
            ));
        }
    }
    body.truncate(cl.min(body.len()));
    Ok(Some(Request {
        method,
        path,
        headers,
        body,
    }))
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn write_response(stream: &mut impl Write, resp: &Response) -> io::Result<()> {
    let mut out = format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason);
    for (k, v) in &resp.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("Cache-Control: no-store\r\n");
    out.push_str("X-Frame-Options: DENY\r\n");
    out.push_str("X-Content-Type-Options: nosniff\r\n");
    out.push_str("Referrer-Policy: no-referrer\r\n");
    out.push_str("Strict-Transport-Security: max-age=3600\r\n");
    out.push_str(
        "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'\r\n",
    );
    out.push_str(&format!("Content-Length: {}\r\n", resp.body.len()));
    out.push_str("Connection: close\r\n\r\n");
    stream.write_all(out.as_bytes())?;
    stream.write_all(resp.body.as_bytes())?;
    stream.flush()
}

fn route(req: &Request, peer: IpAddr, shared: &Shared) -> Response {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => page_for(req, shared),
        ("POST", "/login") => login(req, peer, shared),
        ("POST", "/answer") => answer(req, shared),
        ("GET", "/favicon.ico") => Response::html(404, "Not Found", message_page("Not found")),
        _ => Response::html(404, "Not Found", message_page("Not found")),
    }
}

fn page_for(req: &Request, shared: &Shared) -> Response {
    if !shared.authed(req) {
        return Response::html(200, "OK", login_page(None));
    }
    let pending = shared.pending.lock().unwrap_or_else(|e| e.into_inner());
    let Some(p) = pending.as_ref() else {
        return Response::html(
            200,
            "OK",
            page_shell(
                "<meta http-equiv=\"refresh\" content=\"2\">",
                &message_body(
                    "No question waiting",
                    "Keep this page open. It checks again every 2 seconds.",
                ),
            ),
        );
    };
    if p.resolved {
        return Response::html(200, "OK", sent_page());
    }
    match &p.kind {
        PendingKind::Question { q, repeats } => {
            Response::html(200, "OK", question_page(&p.id, q, *repeats))
        }
        PendingKind::Confirm { q } => Response::html(200, "OK", confirm_page(&p.id, q)),
    }
}

fn login(req: &Request, peer: IpAddr, shared: &Shared) -> Response {
    if !shared.login_allowed(peer) {
        return Response::html(
            429,
            "Too Many Requests",
            login_page(Some("Too many attempts. Wait 30 seconds and try again.")),
        );
    }
    let form = parse_form(&req.body);
    let code = form
        .get("code")
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_default();
    if !ct_eq(code.as_bytes(), shared.code.as_bytes()) {
        shared.login_failed(peer);
        return Response::html(
            401,
            "Unauthorized",
            login_page(Some("Wrong code. Check the code in the guard terminal.")),
        );
    }
    shared.login_ok(peer);
    let Ok(sid) = random_hex(32) else {
        return Response::html(500, "Internal Server Error", message_page("Cannot sign in"));
    };
    shared
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(sid.clone());
    Response {
        status: 303,
        reason: "See Other",
        headers: vec![
            ("Location".into(), "/".into()),
            (
                "Set-Cookie".into(),
                format!(
                    "guard_phone={sid}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=3600"
                ),
            ),
        ],
        body: String::new(),
    }
}

fn answer(req: &Request, shared: &Shared) -> Response {
    if !shared.authed(req) {
        return Response::html(401, "Unauthorized", message_page("Sign in required"));
    }
    let form = parse_form(&req.body);
    let id = form.get("id").cloned().unwrap_or_default();
    let choice = form.get("choice").cloned().unwrap_or_default();
    let mut guard = shared.pending.lock().unwrap_or_else(|e| e.into_inner());
    let Some(p) = guard.as_mut() else {
        return Response::html(409, "Conflict", message_page("No question waiting"));
    };
    if p.id != id || p.resolved {
        return Response::html(
            409,
            "Conflict",
            message_page("This question is no longer waiting"),
        );
    }
    match &p.kind {
        PendingKind::Question { .. } => {
            let answer = match choice.as_str() {
                "once" => Answer::Once,
                "always" => Answer::Always,
                "never" => Answer::Never,
                _ => return Response::html(400, "Bad Request", message_page("Unknown answer")),
            };
            p.answer = Some(answer);
        }
        PendingKind::Confirm { .. } => {
            let confirm = match choice.as_str() {
                "yes" => true,
                "no" => false,
                _ => return Response::html(400, "Bad Request", message_page("Unknown answer")),
            };
            p.confirm = Some(confirm);
        }
    }
    p.resolved = true;
    shared.cv.notify_all();
    Response::html(200, "OK", sent_page())
}

fn sent_page() -> String {
    page_shell(
        "<meta http-equiv=\"refresh\" content=\"1\">",
        &message_body(
            "Answer sent",
            "You can close this page; it refreshes if guard has another question.",
        ),
    )
}

fn page_shell(extra_head: &str, body: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">{extra_head}<title>guard approval</title><style>body{{font-family:system-ui,sans-serif;margin:20px;max-width:560px;line-height:1.45}}button{{display:block;width:100%;padding:14px;margin:10px 0;font-size:17px;border:0;border-radius:8px;color:#fff}}input{{width:100%;box-sizing:border-box;padding:12px;font-size:18px;margin:8px 0 14px}}.allow{{background:#1b7f3b}}.always{{background:#9a5b00}}.never{{background:#a32020}}.signin{{background:#1f5f99}}code{{word-break:break-all}}.err{{color:#a32020}}.muted{{color:#555}}</style></head><body>{body}</body></html>"
    )
}

fn login_page(error: Option<&str>) -> String {
    let err = error
        .map(|e| format!("<p class=\"err\">{}</p>", html_escape(e)))
        .unwrap_or_default();
    page_shell(
        "",
        &format!(
            "<h1>guard approval</h1><p>Enter the login code shown in the guard terminal.</p>{err}<form method=\"post\" action=\"/login\"><input name=\"code\" autocomplete=\"one-time-code\" autocapitalize=\"characters\" autofocus required><button class=\"signin\">Sign in</button></form>"
        ),
    )
}

fn message_body(title: &str, text: &str) -> String {
    format!(
        "<h1>{}</h1><p>{}</p>",
        html_escape(title),
        html_escape(text)
    )
}

fn message_page(text: &str) -> String {
    page_shell("", &format!("<h1>{}</h1>", html_escape(text)))
}

fn question_page(id: &str, q: &Question, repeats: u32) -> String {
    let repeat = if repeats >= crate::approval::RULE_AFTER {
        format!(
            "<p class=\"muted\">You allowed this {} times. Choose \"Always for this project\" to save a rule, or Allow once and guard asks you to confirm the rule.</p>",
            repeats
        )
    } else {
        String::new()
    };
    let taint = if q.taint {
        "<p><b>Tainted session:</b> every outbound send asks; an always rule never bypasses a tainted question.</p>"
    } else {
        ""
    };
    let always = if q.taint {
        ""
    } else {
        "<button class=\"always\" name=\"choice\" value=\"always\">Always for this project</button>"
    };
    let body = format!(
        "<h1>guard asks [{risk} risk]</h1><p><b>Action:</b> <code>{action}</code></p><p><b>Where:</b> <code>{location}</code></p><p><b>How much:</b> {amount}</p><p>{sentence}</p>{taint}{repeat}<form method=\"post\" action=\"/answer\"><input type=\"hidden\" name=\"id\" value=\"{id}\"><button class=\"allow\" name=\"choice\" value=\"once\">Allow once</button>{always}<button class=\"never\" name=\"choice\" value=\"never\">Never</button></form>",
        risk = html_escape(&q.risk),
        action = html_escape(&q.action),
        location = html_escape(&q.location),
        amount = html_escape(&q.amount),
        sentence = html_escape(&q.sentence),
        id = html_escape(id),
    );
    page_shell("", &body)
}

fn confirm_page(id: &str, q: &Question) -> String {
    let body = format!(
        "<h1>Save an always rule?</h1><p>You allowed this 3 times. Always allow <code>{}</code> for this project?</p><form method=\"post\" action=\"/answer\"><input type=\"hidden\" name=\"id\" value=\"{}\"><button class=\"always\" name=\"choice\" value=\"yes\">Always allow</button><button class=\"never\" name=\"choice\" value=\"no\">No</button></form>",
        html_escape(&q.action),
        html_escape(id)
    );
    page_shell("", &body)
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn parse_form(body: &[u8]) -> HashMap<String, String> {
    let text = String::from_utf8_lossy(body);
    let mut map = HashMap::new();
    for pair in text.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(url_decode(k), url_decode(v));
    }
    map
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push(h * 16 + l);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

fn random_bytes(n: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0u8; n];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn random_hex(n: usize) -> io::Result<String> {
    let bytes = random_bytes(n)?;
    let mut s = String::with_capacity(n * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    Ok(s)
}

fn login_code() -> io::Result<String> {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let bytes = random_bytes(8)?;
    Ok(bytes
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect())
}

fn local_ipv4s() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() && (*ifa.ifa_addr).sa_family as u16 == libc::AF_INET as u16 {
                let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                if !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_link_local()
                    && !out.contains(&ip)
                {
                    out.push(ip);
                }
            }
            cur = (*cur).ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out.sort();
    out
}

fn phone_urls(addr: SocketAddr) -> Vec<String> {
    let port = addr.port();
    let ips: Vec<IpAddr> = match addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => {
            let mut list: Vec<IpAddr> = local_ipv4s().into_iter().map(IpAddr::V4).collect();
            if list.is_empty() {
                list.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
            }
            list
        }
        IpAddr::V6(v6) if v6.is_unspecified() => vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
        ip => vec![ip],
    };
    ips.into_iter()
        .map(|ip| match ip {
            IpAddr::V4(v4) => format!("https://{v4}:{port}/"),
            IpAddr::V6(v6) => format!("https://[{v6}]:{port}/"),
        })
        .collect()
}

fn certificate_names(addr: SocketAddr) -> Vec<String> {
    let mut names = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    for ip in local_ipv4s() {
        let s = ip.to_string();
        if !names.contains(&s) {
            names.push(s);
        }
    }
    if !addr.ip().is_unspecified() {
        let bound = addr.ip().to_string();
        if !names.contains(&bound) {
            names.push(bound);
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::ClientConfig;
    use rustls::RootCertStore;
    use rustls::pki_types::ServerName;

    struct ClientResponse {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
    }

    impl ClientResponse {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    fn question(key: &str, taint: bool) -> Question {
        Question {
            kind: if taint { "taint" } else { "network" }.into(),
            key: key.into(),
            risk: "high".into(),
            action: "POST example.test/<path>".into(),
            location: "sandbox".into(),
            amount: "1 request".into(),
            sentence: "test sentence".into(),
            taint,
        }
    }

    fn request(
        ph: &PhoneApprover,
        method: &str,
        path: &str,
        body: &str,
        cookie: Option<&str>,
    ) -> ClientResponse {
        let addr = ph.info.listen;
        let mut roots = RootCertStore::empty();
        roots.add(ph.cert_der.clone()).unwrap();
        let mut cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
        let conn = rustls::ClientConnection::new(Arc::new(cfg), name).unwrap();
        let tcp = TcpStream::connect(addr).unwrap();
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
        let mut tls = StreamOwned::new(conn, tcp);
        let mut raw = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        if let Some(c) = cookie {
            raw.push_str(&format!("Cookie: {c}\r\n"));
        }
        if method == "POST" {
            raw.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
        }
        raw.push_str("\r\n");
        raw.push_str(body);
        tls.write_all(raw.as_bytes()).unwrap();
        tls.flush().unwrap();
        let mut out = String::new();
        tls.read_to_string(&mut out).unwrap();
        let (head, body) = out.split_once("\r\n\r\n").unwrap();
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        let mut headers = Vec::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        ClientResponse {
            status,
            headers,
            body: body.to_string(),
        }
    }

    fn login(ph: &PhoneApprover) -> String {
        let code = ph.info.code.to_ascii_lowercase();
        let resp = request(ph, "POST", "/login", &format!("code={code}"), None);
        assert_eq!(resp.status, 303, "{}", resp.body);
        let set = resp.header("Set-Cookie").unwrap();
        assert!(set.contains("HttpOnly"));
        assert!(set.contains("SameSite=Strict"));
        set.split(';').next().unwrap().to_string()
    }

    fn pending_id(page: &str) -> String {
        let marker = "name=\"id\" value=\"";
        let start = page.find(marker).expect("id field in page") + marker.len();
        let end = page[start..].find('"').unwrap() + start;
        page[start..end].to_string()
    }

    #[test]
    fn phone_login_question_answer_round_trip() {
        let ph = Arc::new(
            PhoneApprover::start_with_timeout("127.0.0.1:0", Duration::from_secs(5)).unwrap(),
        );
        assert_eq!(ph.info.code.len(), 8);
        assert!(
            ph.info().urls[0]
                .starts_with(&format!("https://127.0.0.1:{}/", ph.info().listen.port()))
        );
        assert!(ph.banner().contains(&ph.info().code));
        let q = question("network:p", false);
        let waiter = {
            let ph = ph.clone();
            let q = q.clone();
            std::thread::spawn(move || ph.answer(&q, 1))
        };
        // The waiting question is not shown before login.
        let anon = request(&ph, "GET", "/", "", None);
        assert_eq!(anon.status, 200);
        assert!(anon.body.contains("Enter the login code"));
        assert!(!anon.body.contains("example.test"));

        // Answering without a session fails closed.
        let anon_answer = request(&ph, "POST", "/answer", "id=x&choice=once", None);
        assert_eq!(anon_answer.status, 401);

        // Wrong code is refused; correct code sets a session cookie.
        let wrong = request(&ph, "POST", "/login", "code=NOPE", None);
        assert_eq!(wrong.status, 401);
        let cookie = login(&ph);

        // The logged-in page shows the question and the choices.
        let page = request(&ph, "GET", "/", "", Some(&cookie));
        assert_eq!(page.status, 200);
        assert!(page.body.contains("POST example.test/&lt;path&gt;"));
        assert!(page.body.contains("Allow once"));
        assert!(page.body.contains("Always for this project"));
        assert!(page.body.contains("test sentence"));
        let id = pending_id(&page.body);

        assert_eq!(
            request(
                &ph,
                "POST",
                "/answer",
                &format!("id={id}&choice=bogus"),
                Some(&cookie)
            )
            .status,
            400
        );
        let sent = request(
            &ph,
            "POST",
            "/answer",
            &format!("id={id}&choice=once"),
            Some(&cookie),
        );
        assert_eq!(sent.status, 200);
        assert!(sent.body.contains("Answer sent"));
        assert_eq!(waiter.join().unwrap(), Answer::Once);
        // Replay cannot change the answer and the page no longer waits.
        let replay = request(
            &ph,
            "POST",
            "/answer",
            &format!("id={id}&choice=never"),
            Some(&cookie),
        );
        assert_eq!(replay.status, 409);
        let idle = request(&ph, "GET", "/", "", Some(&cookie));
        assert!(idle.body.contains("No question waiting"));
    }

    #[test]
    fn phone_timeout_and_stop_fail_closed() {
        let ph =
            PhoneApprover::start_with_timeout("127.0.0.1:0", Duration::from_millis(80)).unwrap();
        let q = question("network:t", false);
        let start = Instant::now();
        assert_eq!(ph.answer(&q, 1), Answer::Never);
        assert!(start.elapsed() >= Duration::from_millis(60));
        assert!(!ph.confirm_rule(&q));
        drop(ph);
    }

    #[test]
    fn phone_confirm_and_always_answer() {
        let ph = Arc::new(
            PhoneApprover::start_with_timeout("127.0.0.1:0", Duration::from_secs(5)).unwrap(),
        );
        let cookie = login(&ph);
        let q = question("network:c", false);
        let waiter = {
            let ph = ph.clone();
            let q = q.clone();
            std::thread::spawn(move || ph.confirm_rule(&q))
        };
        // Wait until the confirm page is shown.
        let mut page = None;
        for _ in 0..100 {
            let p = request(&ph, "GET", "/", "", Some(&cookie));
            if p.body.contains("Save an always rule?") {
                page = Some(p);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let page = page.unwrap();
        let id = pending_id(&page.body);
        let sent = request(
            &ph,
            "POST",
            "/answer",
            &format!("id={id}&choice=yes"),
            Some(&cookie),
        );
        assert_eq!(sent.status, 200);
        assert!(waiter.join().unwrap());

        let waiter = {
            let ph = ph.clone();
            let q = q.clone();
            std::thread::spawn(move || ph.answer(&q, 4))
        };
        let mut page = None;
        for _ in 0..100 {
            let p = request(&ph, "GET", "/", "", Some(&cookie));
            if p.body.contains("You allowed this 4 times") {
                page = Some(p);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let page = page.unwrap();
        let id = pending_id(&page.body);
        let sent = request(
            &ph,
            "POST",
            "/answer",
            &format!("id={id}&choice=always"),
            Some(&cookie),
        );
        assert_eq!(sent.status, 200);
        assert_eq!(waiter.join().unwrap(), Answer::Always);
    }

    #[test]
    fn phone_taint_page_has_no_always_and_login_is_rate_limited() {
        let ph = Arc::new(
            PhoneApprover::start_with_timeout("127.0.0.1:0", Duration::from_secs(5)).unwrap(),
        );
        let cookie = login(&ph);
        let q = question("taint:x", true);
        let waiter = {
            let ph = ph.clone();
            let q = q.clone();
            std::thread::spawn(move || ph.answer(&q, 1))
        };
        let mut page = None;
        for _ in 0..100 {
            let p = request(&ph, "GET", "/", "", Some(&cookie));
            if p.body.contains("Tainted session") {
                page = Some(p);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let page = page.unwrap();
        assert!(!page.body.contains("Always for this project"));
        let id = pending_id(&page.body);
        assert_eq!(
            request(
                &ph,
                "POST",
                "/answer",
                &format!("id={id}&choice=never"),
                Some(&cookie)
            )
            .status,
            200
        );
        assert_eq!(waiter.join().unwrap(), Answer::Never);

        // Five wrong codes from the same address block further logins.
        drop(ph);
        let ph = PhoneApprover::start_with_timeout("127.0.0.1:0", Duration::from_secs(5)).unwrap();
        for _ in 0..LOGIN_MAX_FAILS {
            assert_eq!(
                request(&ph, "POST", "/login", "code=WRONG", None).status,
                401
            );
        }
        let blocked = request(
            &ph,
            "POST",
            "/login",
            &format!("code={}", ph.info.code),
            None,
        );
        assert_eq!(blocked.status, 429);
    }

    #[test]
    fn phone_helpers_and_bad_address() {
        assert!(
            PhoneApprover::start_with_timeout("not-an-address", Duration::from_secs(1)).is_err()
        );
        assert_eq!(html_escape("a<b>&\"'"), "a&lt;b&gt;&amp;&quot;&#39;");
        let form = parse_form(b"id=abc&code=A%2BB+C&empty");
        assert_eq!(form.get("code").unwrap(), "A+B C");
        assert_eq!(form.get("empty").unwrap(), "");
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
