//! guard: the aio-rs app (cell `session`, log formatting, CLI helpers).

use aio::Door;
use guard_core::record::{RecordEntry, next_entry, verify};

/// What guard keeps: every session event, hash-chained.
#[aio::cell(persist, id = "session")]
pub struct Session {
    pub entries: Vec<RecordEntry>,
}

#[aio::methods]
impl Session {
    /// Start a guarded session (one record event).
    pub fn start(&mut self, cx: &aio::Cx, agent: String, project: String) -> aio::Result {
        aio::ensure!(!agent.trim().is_empty(), "an agent command is needed");
        aio::ensure!(!project.trim().is_empty(), "a project path is needed");
        self.push(
            cx,
            "start",
            "allow",
            "guard:run",
            &format!("agent={agent}; project={project}"),
            "",
        );
        Ok(())
    }

    /// Record one network decision. Host names and verdicts only.
    pub fn connect(
        &mut self,
        cx: &aio::Cx,
        host: String,
        verdict: String,
        rule: String,
    ) -> aio::Result {
        aio::ensure!(!host.trim().is_empty(), "a host is needed");
        aio::ensure!(
            matches!(verdict.as_str(), "allow" | "ask" | "block"),
            "verdict must be allow, ask or block"
        );
        self.push(cx, "connect", &verdict, &rule, &host, "");
        Ok(())
    }

    /// Record a policy decision (file or network).
    pub fn decide(
        &mut self,
        cx: &aio::Cx,
        action: String,
        verdict: String,
        rule: String,
        detail: String,
    ) -> aio::Result {
        aio::ensure!(
            matches!(verdict.as_str(), "allow" | "ask" | "block"),
            "verdict must be allow, ask or block"
        );
        self.push(
            cx,
            "decide",
            &verdict,
            &rule,
            &format!("{action}: {detail}"),
            "",
        );
        Ok(())
    }

    /// Finish a session with its exit code, changed files and snapshot id.
    pub fn finish(
        &mut self,
        cx: &aio::Cx,
        code: i32,
        changed_files: Vec<String>,
        snapshot: String,
    ) -> aio::Result {
        let result = if changed_files.is_empty() {
            format!("exit={code}; no file changes")
        } else {
            format!("exit={code}; {}", changed_files.join(", "))
        };
        self.push(
            cx,
            "finish",
            &format!("exit={code}"),
            "",
            &result,
            &snapshot,
        );
        Ok(())
    }

    /// Record an undo back to the state before one snapshot.
    pub fn undo(
        &mut self,
        cx: &aio::Cx,
        snapshot: String,
        restored_files: Vec<String>,
    ) -> aio::Result {
        aio::ensure!(!snapshot.trim().is_empty(), "a snapshot id is needed");
        let result = restore_result(&restored_files);
        self.push(cx, "undo", "allow", "guard:undo", &result, &snapshot);
        Ok(())
    }

    /// Record a restore to the state before a chosen snapshot time.
    pub fn restore(
        &mut self,
        cx: &aio::Cx,
        snapshot: String,
        restored_files: Vec<String>,
    ) -> aio::Result {
        aio::ensure!(!snapshot.trim().is_empty(), "a snapshot id is needed");
        let result = restore_result(&restored_files);
        self.push(cx, "restore", "allow", "guard:restore", &result, &snapshot);
        Ok(())
    }
}

fn restore_result(files: &[String]) -> String {
    if files.is_empty() {
        "already matched snapshot".into()
    } else {
        files.join(", ")
    }
}

impl Session {
    fn push(
        &mut self,
        cx: &aio::Cx,
        action: &str,
        decision: &str,
        rule: &str,
        result: &str,
        snapshot: &str,
    ) {
        let e = next_entry(
            &self.entries,
            cx.now(),
            action,
            decision,
            rule,
            result,
            snapshot,
        );
        self.entries.push(e);
    }
}

/// Format the record for `guard log` (table or JSON) and verify its chain.
pub fn log_report(entries: &[RecordEntry], json: bool) -> (String, bool) {
    let chain = verify(entries);
    let ok = chain.is_ok();
    if json {
        let value = aio::serde_json::json!({
            "ok": ok,
            "error": chain.as_ref().err(),
            "entries": entries,
        });
        let text = aio::serde_json::to_string_pretty(&value)
            .unwrap_or_else(|e| format!("{{\"ok\":false,\"error\":\"{e}\"}}"));
        return (text, ok);
    }
    if entries.is_empty() {
        return ("no sessions recorded yet".into(), true);
    }
    use aio::cli::{Column, Style, table};
    let cols = [
        Column::left("seq"),
        Column::left("time"),
        Column::left("action"),
        Column::left("decision"),
        Column::left("rule"),
        Column::left("snapshot"),
        Column::left("result"),
        Column::left("hash"),
    ];
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|e| {
            vec![
                e.seq.to_string(),
                format_time(e.at),
                e.action.clone(),
                e.decision.clone(),
                e.rule.clone(),
                clip(&e.snapshot, 24),
                clip(&e.result, 60),
                e.hash.chars().take(12).collect(),
            ]
        })
        .collect();
    let mut out = table(&cols, &rows, Style::stdout());
    match chain {
        Ok(()) => out.push_str(&format!("\nchain: OK ({} entries)", entries.len())),
        Err(e) => out.push_str(&format!("\nchain: BROKEN: {e}")),
    }
    (out, ok)
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

fn format_time(ms: i64) -> String {
    // Readable UTC timestamp without extra dependencies (Howard Hinnant's
    // days-from-civil inverse).
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86400);
    let sod = secs.rem_euclid(86400);
    let (h, m, s) = (sod / 3600, (sod % 3600) / 60, sod % 60);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mth = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mth <= 2 { y + 1 } else { y };
    format!("{y:04}-{mth:02}-{d:02} {h:02}:{m:02}:{s:02}Z")
}

/// Record a connection through any door (used by the CLI adapter and tests).
pub fn record_call(
    door: &impl Door<Session>,
    method: &str,
    args: aio::serde_json::Value,
) -> Result<(), String> {
    door.call(method, args).map(|_| ()).map_err(|e| e.why)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aio::serde_json::json;

    #[test]
    fn session_records_a_verifiable_chain() {
        let h = aio::Handle::<Session>::memory();
        h.call("start", json!(["claude", "/tmp/project"])).unwrap();
        h.call(
            "connect",
            json!(["registry.npmjs.org", "allow", "allow:registry.npmjs.org"]),
        )
        .unwrap();
        h.call("connect", json!(["evil.example", "block", "default:block"]))
            .unwrap();
        h.call(
            "finish",
            json!([0, ["M README.md"], "20261216T131500123Z-1"]),
        )
        .unwrap();
        let entries = h.read(|s| s.entries.clone());
        assert_eq!(entries.len(), 4);
        assert!(verify(&entries).is_ok());
        assert_eq!(entries[0].action, "start");
        assert_eq!(entries[1].decision, "allow");
        assert_eq!(entries[2].decision, "block");
        assert_eq!(entries[3].action, "finish");
        assert_eq!(entries[3].snapshot, "20261216T131500123Z-1");
        assert!(entries[2].prev == entries[1].hash);

        let (text, ok) = log_report(&entries, false);
        assert!(ok, "{text}");
        assert!(text.contains("chain: OK"), "{text}");
        let (json_text, ok) = log_report(&entries, true);
        assert!(ok);
        assert!(json_text.contains("registry.npmjs.org"), "{json_text}");
    }

    #[test]
    fn refusals_do_not_change_the_record() {
        let h = aio::Handle::<Session>::memory();
        let err = h.call("start", json!([" ", "/tmp/p"])).unwrap_err();
        assert!(err.why.contains("agent"));
        let err = h.call("connect", json!(["x", "maybe", "r"])).unwrap_err();
        assert!(err.why.contains("verdict"));
        assert!(h.read(|s| s.entries.is_empty()));
        let (text, ok) = log_report(&h.read(|s| s.entries.clone()), false);
        assert!(ok);
        assert!(text.contains("no sessions"));
    }
}
