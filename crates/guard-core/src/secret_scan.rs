//! Outgoing data checks: canary tokens and real secret patterns.
//!
//! Scans request headers, URLs/hostnames, plain-HTTP bodies and initial bytes
//! of a CONNECT stream. Hostnames are checked before DNS resolution, so a
//! secret placed in a host name never leaves as a lookup. Percent-encoded
//! copies are checked too.

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding {
    Canary,
    Pattern(&'static str),
}

impl Finding {
    pub fn rule(&self) -> String {
        match self {
            Finding::Canary => "theft:canary".into(),
            Finding::Pattern(name) => format!("secret:{name}"),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Scanner {
    canaries: Vec<String>,
}

impl Scanner {
    pub fn new(canaries: &[String]) -> Self {
        Self {
            canaries: canaries
                .iter()
                .map(|c| c.to_ascii_lowercase())
                .filter(|c| !c.is_empty())
                .collect(),
        }
    }

    /// Scan raw bytes (headers, TLS hello prefix or a plain HTTP body).
    pub fn scan_bytes(&self, data: &[u8]) -> Option<Finding> {
        let text = String::from_utf8_lossy(data);
        self.scan_text(&text)
    }

    /// Scan text, its percent-decoded form, and its lowercase form.
    pub fn scan_text(&self, text: &str) -> Option<Finding> {
        if let Some(f) = self.scan_one(text) {
            return Some(f);
        }
        if text.contains('%')
            && let Some(decoded) = percent_decode(text)
            && decoded != text
            && let Some(f) = self.scan_one(&decoded)
        {
            return Some(f);
        }
        None
    }

    fn scan_one(&self, text: &str) -> Option<Finding> {
        let lower = text.to_ascii_lowercase();
        for c in &self.canaries {
            if lower.contains(c.as_str()) {
                return Some(Finding::Canary);
            }
        }
        scan_patterns(&lower).map(Finding::Pattern)
    }
}

fn scan_patterns(s: &str) -> Option<&'static str> {
    if has_private_key(s) {
        return Some("private-key");
    }
    if has_prefix_run(s, "akia", 16, b"")
        || has_prefix_run(s, "asia", 16, b"")
        || has_prefix_run(s, "aida", 16, b"")
        || has_prefix_run(s, "aroa", 16, b"")
    {
        return Some("aws-access-key");
    }
    if has_prefix_run(s, "github_pat_", 20, b"_")
        || has_prefix_run(s, "ghp_", 30, b"")
        || has_prefix_run(s, "gho_", 30, b"")
        || has_prefix_run(s, "ghu_", 30, b"")
        || has_prefix_run(s, "ghs_", 30, b"")
        || has_prefix_run(s, "ghr_", 30, b"")
    {
        return Some("github-token");
    }
    if has_prefix_run(s, "sk-ant-", 16, b"-_") {
        return Some("anthropic-key");
    }
    if has_prefix_run(s, "sk-proj-", 20, b"-_") || has_prefix_run(s, "sk-", 32, b"-_") {
        return Some("openai-key");
    }
    if has_prefix_run(s, "xoxb-", 10, b"-")
        || has_prefix_run(s, "xoxp-", 10, b"-")
        || has_prefix_run(s, "xoxa-", 10, b"-")
        || has_prefix_run(s, "xoxr-", 10, b"-")
        || has_prefix_run(s, "xoxs-", 10, b"-")
    {
        return Some("slack-token");
    }
    if has_prefix_run(s, "sk_live_", 16, b"")
        || has_prefix_run(s, "rk_live_", 16, b"")
        || has_prefix_run(s, "whsec_", 16, b"")
    {
        return Some("stripe-key");
    }
    if has_prefix_run(s, "aiza", 30, b"-_") {
        return Some("google-api-key");
    }
    if has_prefix_run(s, "npm_", 30, b"") {
        return Some("npm-token");
    }
    if has_prefix_run(s, "pypi-", 20, b"-_") {
        return Some("pypi-token");
    }
    if has_prefix_run(s, "glpat-", 16, b"-_") {
        return Some("gitlab-token");
    }
    if has_prefix_run(s, "dop_v1_", 20, b"") {
        return Some("digitalocean-token");
    }
    if has_prefix_run(s, "hf_", 24, b"") {
        return Some("huggingface-token");
    }
    if has_jwt(s) {
        return Some("jwt");
    }
    None
}

fn has_prefix_run(s: &str, prefix: &str, min_run: usize, extra: &[u8]) -> bool {
    let mut rest = s;
    while let Some(pos) = rest.find(prefix) {
        let after = &rest[pos + prefix.len()..];
        let run = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || extra.contains(b))
            .count();
        if run >= min_run {
            return true;
        }
        rest = &rest[pos + 1..];
    }
    false
}

fn has_private_key(s: &str) -> bool {
    let mut rest = s;
    while let Some(pos) = rest.find("-----begin ") {
        let after = &rest[pos + 11..];
        let head: String = after.chars().take(48).collect();
        if head.contains("private key-----") {
            return true;
        }
        rest = &rest[pos + 1..];
    }
    false
}

fn has_jwt(s: &str) -> bool {
    let b = s.as_bytes();
    for i in 0..b.len() {
        if i > 0 && (b[i - 1].is_ascii_alphanumeric() || matches!(b[i - 1], b'_' | b'-')) {
            continue;
        }
        if b[i..].starts_with(b"eyj") {
            let mut j = i + 3;
            let start = j;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || matches!(b[j], b'_' | b'-')) {
                j += 1;
            }
            if j - start >= 8 && j < b.len() && b[j] == b'.' {
                let payload = j + 1;
                if b[payload..].starts_with(b"eyj") {
                    return true;
                }
            }
        }
    }
    false
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let mut changed = false;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex_val(b[i + 1]), hex_val(b[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            changed = true;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    if !changed {
        return None;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_canary_in_url_or_hostname_and_is_case_insensitive() {
        let token = "guard-canary-0123456789abcdef0123456789abcdef";
        let s = Scanner::new(&[token.into()]);
        assert_eq!(
            s.scan_text("GET http://x.example/?k=GUARD-CANARY-0123456789abcdef0123456789abcdef"),
            Some(Finding::Canary)
        );
        assert_eq!(s.scan_bytes(b"GET /ok HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    fn finds_real_secret_patterns_and_percent_encoded() {
        let s = Scanner::default();
        assert_eq!(
            s.scan_text("key=AKIAIOSFODNN7EXAMPLE"),
            Some(Finding::Pattern("aws-access-key"))
        );
        assert_eq!(
            s.scan_text("?k=AKIA%49OSFODNN7EXAMPLE"),
            Some(Finding::Pattern("aws-access-key"))
        );
        assert_eq!(
            s.scan_text("token ghp_0123456789abcdefghijklmnopqrstuvwxyz012345"),
            Some(Finding::Pattern("github-token"))
        );
        assert_eq!(
            s.scan_text("-----BEGIN OPENSSH PRIVATE KEY-----\nabc"),
            Some(Finding::Pattern("private-key"))
        );
        assert_eq!(
            s.scan_text("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"),
            Some(Finding::Pattern("jwt"))
        );
    }

    #[test]
    fn normal_requests_are_clean() {
        let s = Scanner::default();
        assert_eq!(
            s.scan_text("GET http://127.0.0.1:8080/tiny-1.0.0.tgz HTTP/1.1\r\nHost: 127.0.0.1"),
            None
        );
        assert_eq!(
            s.scan_text("GET /registry.npmjs.org/@types/node/-/node-22.0.0.tgz"),
            None
        );
        assert_eq!(
            s.scan_text("{\"name\":\"guard-tiny\",\"version\":\"1.0.0\"}"),
            None
        );
    }
}
