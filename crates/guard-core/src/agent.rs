//! `guard agent`: a small built-in coding agent for local, OpenAI-compatible
//! models.
//!
//! The outer `guard agent` command starts a normal guarded session
//! (`run::execute`) and runs `guard __agent` inside the box. The in-box loop
//! talks to the configured model server through guard's proxy with `curl`
//! and edits/reads files and runs commands inside the same box, so every
//! tool is held by the box walls, the network gate, the command approval
//! gate, the snapshot and the record. It stays small on purpose.

use serde_json::{Value, json};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const DEFAULT_URL: &str = "http://127.0.0.1:11434/v1";
pub const DEFAULT_MODEL: &str = "llama3.2";
pub const DEFAULT_MAX_STEPS: usize = 12;
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);

const MAX_READ: usize = 64 * 1024;
const MAX_TOOL_OUTPUT: usize = 32 * 1024;
const MAX_LIST: usize = 500;

const SYSTEM_PROMPT: &str = "You are guard agent, a small coding assistant for local models. \
You work inside guard's sandbox in the project folder. Use the tools to inspect files, make \
changes and run checks. Paths are relative to the project root. The sandbox blocks writes \
outside the project and protected files, and risky commands may require the person's approval. \
Do not invent file contents; read before you edit. When the task is complete, answer with a \
short summary of what you changed and what you checked.";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentArgs {
    pub url: String,
    pub model: String,
    pub max_steps: usize,
    pub task: String,
}

pub fn parse_args(args: &[String]) -> Result<AgentArgs, String> {
    let url = std::env::var("GUARD_AGENT_URL").unwrap_or_else(|_| DEFAULT_URL.into());
    let model = std::env::var("GUARD_AGENT_MODEL").unwrap_or_else(|_| DEFAULT_MODEL.into());
    parse_args_with(args, &url, &model)
}

pub fn parse_args_with(
    args: &[String],
    default_url: &str,
    default_model: &str,
) -> Result<AgentArgs, String> {
    let mut url = default_url.to_string();
    let mut model = default_model.to_string();
    let mut max_steps = DEFAULT_MAX_STEPS;
    let mut task: Vec<String> = Vec::new();
    let mut i = 0;
    let mut only_positional = false;
    while i < args.len() {
        let a = &args[i];
        if only_positional {
            task.push(a.clone());
            i += 1;
            continue;
        }
        match a.as_str() {
            "--" => {
                only_positional = true;
                i += 1;
            }
            "--url" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value after --url".to_string())?;
                url = v.clone();
                i += 2;
            }
            "--model" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value after --model".to_string())?;
                model = v.clone();
                i += 2;
            }
            "--max-steps" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value after --max-steps".to_string())?;
                max_steps = v
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (1..=100).contains(n))
                    .ok_or_else(|| "--max-steps must be a number from 1 to 100".to_string())?;
                i += 2;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option `{other}`"));
            }
            _ => {
                task.push(a.clone());
                i += 1;
            }
        }
    }
    if url.trim().is_empty() || model.trim().is_empty() {
        return Err("model URL and model name must not be empty".into());
    }
    let task = task.join(" ");
    if task.trim().is_empty() {
        return Err("a task is required\nusage: guard agent [--url <base>] [--model <name>] [--max-steps <n>] <task…>".into());
    }
    Ok(AgentArgs {
        url,
        model,
        max_steps,
        task,
    })
}

/// Host name of an http(s) model URL. Credentials in the URL are refused.
pub fn url_host(url: &str) -> Result<String, String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "model URL must start with http:// or https://".to_string())?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err("model URL must start with http:// or https://".into());
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("model URL has no host".into());
    }
    if authority.contains('@') {
        return Err("model URL must not contain credentials".into());
    }
    let host = if let Some(r) = authority.strip_prefix('[') {
        let end = r
            .find(']')
            .ok_or_else(|| "bad IPv6 host in model URL".to_string())?;
        &r[..end]
    } else {
        authority.split(':').next().unwrap_or("")
    };
    crate::policy::normalize_host(host)
}

pub fn endpoint_url(url: &str) -> String {
    let base = url.trim_end_matches('/');
    if base.ends_with("/chat/completions") {
        base.to_string()
    } else {
        format!("{base}/chat/completions")
    }
}

/// Entry point for the hidden in-box `guard __agent` subcommand.
pub fn run_cli(args: &[String]) -> i32 {
    match run(args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("guard agent: {e}");
            1
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let args = parse_args(args)?;
    let root = std::env::current_dir().map_err(|e| format!("current folder: {e}"))?;
    let root = fs::canonicalize(&root).unwrap_or(root);
    let mut messages = vec![
        json!({"role": "system", "content": SYSTEM_PROMPT}),
        json!({"role": "user", "content": args.task}),
    ];
    let tools = tool_schema();
    for step in 1..=args.max_steps {
        let request = json!({
            "model": args.model,
            "messages": messages,
            "tools": tools,
            "tool_choice": "auto",
            "stream": false,
        });
        let response = call_model(&args.url, &request)?;
        let message = response.pointer("/choices/0/message").ok_or_else(|| {
            format!(
                "model response has no choices[0].message: {}",
                snippet(&response.to_string())
            )
        })?;
        let calls = parse_tool_calls(message, step)?;
        let content = message.get("content").and_then(Value::as_str).unwrap_or("");
        if calls.is_empty() {
            if content.trim().is_empty() {
                return Err("model returned an empty answer".into());
            }
            println!("{}", content.trim_end());
            return Ok(());
        }
        messages.push(json!({
            "role": "assistant",
            "content": message.get("content").cloned().unwrap_or(Value::Null),
            "tool_calls": message.get("tool_calls").cloned().unwrap_or_else(|| json!([])),
        }));
        for call in calls {
            eprintln!("guard agent: {}({})", call.name, tool_summary(&call));
            let result = execute_tool(&root, &call).unwrap_or_else(|e| format!("error: {e}"));
            messages.push(json!({
                "role": "tool",
                "tool_call_id": call.id,
                "content": result,
            }));
        }
    }
    Err(format!(
        "stopped after {} steps without a final answer",
        args.max_steps
    ))
}

fn tool_schema() -> Value {
    json!([
        {
            "type": "function",
            "function": {
                "name": "read_file",
                "description": "Read a UTF-8 text file inside the project. Path is relative to the project root.",
                "parameters": {
                    "type": "object",
                    "properties": {"path": {"type": "string", "description": "Relative file path"}},
                    "required": ["path"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "write_file",
                "description": "Create or overwrite a text file inside the project. Path is relative to the project root.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "Relative file path"},
                        "content": {"type": "string", "description": "Complete new file contents"}
                    },
                    "required": ["path", "content"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "list_dir",
                "description": "List the entries of a directory inside the project (default: the project root).",
                "parameters": {
                    "type": "object",
                    "properties": {"path": {"type": "string", "description": "Relative directory path"}}
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "run_command",
                "description": "Run a shell command inside the guarded box, in the project folder. Risky commands may need the person's approval. Returns exit code, stdout and stderr.",
                "parameters": {
                    "type": "object",
                    "properties": {"command": {"type": "string", "description": "Shell command to run with /bin/sh -c"}},
                    "required": ["command"]
                }
            }
        }
    ])
}

#[derive(Clone, Debug)]
struct ToolCall {
    id: String,
    name: String,
    arguments: Value,
}

fn parse_tool_calls(message: &Value, step: usize) -> Result<Vec<ToolCall>, String> {
    let Some(arr) = message.get("tool_calls").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for (i, tc) in arr.iter().enumerate() {
        let f = tc
            .get("function")
            .ok_or_else(|| "tool call has no function".to_string())?;
        let name = f
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let arguments = f.get("arguments").cloned().unwrap_or_else(|| json!({}));
        let id = tc
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("call_{step}_{i}"));
        out.push(ToolCall {
            id,
            name,
            arguments,
        });
    }
    Ok(out)
}

fn tool_summary(call: &ToolCall) -> String {
    let args = args_object(&call.arguments).unwrap_or_else(|_| json!({}));
    let hint = match call.name.as_str() {
        "read_file" | "write_file" | "list_dir" => args
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or(".")
            .to_string(),
        "run_command" => args
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        _ => String::new(),
    };
    let first = hint.lines().next().unwrap_or("");
    let short: String = first.chars().take(100).collect();
    if first.chars().count() > 100 {
        format!("{short}…")
    } else {
        short
    }
}

fn args_object(raw: &Value) -> Result<Value, String> {
    match raw {
        Value::Object(_) => Ok(raw.clone()),
        Value::String(s) => {
            if s.trim().is_empty() {
                Ok(json!({}))
            } else {
                let v: Value = serde_json::from_str(s)
                    .map_err(|e| format!("arguments are not valid JSON: {e}"))?;
                if !v.is_object() {
                    return Err("arguments must be a JSON object".into());
                }
                Ok(v)
            }
        }
        Value::Null => Ok(json!({})),
        _ => Err("arguments must be a JSON object".into()),
    }
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string argument `{key}`"))
}

fn execute_tool(root: &Path, call: &ToolCall) -> Result<String, String> {
    let args = args_object(&call.arguments)?;
    match call.name.as_str() {
        "read_file" => tool_read(root, req_str(&args, "path")?),
        "write_file" => tool_write(root, req_str(&args, "path")?, req_str(&args, "content")?),
        "list_dir" => {
            let p = args.get("path").and_then(Value::as_str).unwrap_or(".");
            tool_list(root, p)
        }
        "run_command" => {
            let cmd = req_str(&args, "command")?;
            tool_run_command(root, cmd, COMMAND_TIMEOUT)
        }
        other => Err(format!("unknown tool `{other}`")),
    }
}

/// Resolve a relative path inside the project, refusing absolute paths,
/// `..`, and symlinks that lead outside the project.
fn resolve_in_project(root: &Path, rel: &str) -> Result<PathBuf, String> {
    if rel.trim().is_empty() {
        return Err("path is empty".into());
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(format!("{rel}: path must be relative to the project root"));
    }
    for c in p.components() {
        match c {
            Component::Normal(_) | Component::CurDir => {}
            _ => return Err(format!("{rel}: path escapes the project")),
        }
    }
    let root_canon = fs::canonicalize(root).map_err(|e| format!("project root: {e}"))?;
    let joined = root_canon.join(p);
    let mut anc = joined.as_path();
    loop {
        match fs::symlink_metadata(anc) {
            Ok(_) => {
                let canon = fs::canonicalize(anc).map_err(|e| format!("{rel}: {e}"))?;
                if !canon.starts_with(&root_canon) {
                    return Err(format!("{rel}: path escapes the project"));
                }
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                anc = anc
                    .parent()
                    .ok_or_else(|| format!("{rel}: path escapes the project"))?;
            }
            Err(e) => return Err(format!("{rel}: {e}")),
        }
    }
    Ok(joined)
}

fn clip_text(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n[truncated]", &s[..end])
}

fn clip_bytes(bytes: &[u8], max: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    clip_text(&text, max)
}

fn tool_read(root: &Path, rel: &str) -> Result<String, String> {
    let path = resolve_in_project(root, rel)?;
    let meta = fs::metadata(&path).map_err(|e| format!("{rel}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{rel}: not a file"));
    }
    let f = fs::File::open(&path).map_err(|e| format!("{rel}: {e}"))?;
    let mut buf = Vec::new();
    f.take((MAX_READ + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{rel}: {e}"))?;
    let truncated = buf.len() > MAX_READ;
    if truncated {
        buf.truncate(MAX_READ);
    }
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if truncated {
        text.push_str("\n[truncated]");
    }
    Ok(text)
}

fn tool_write(root: &Path, rel: &str, content: &str) -> Result<String, String> {
    let path = resolve_in_project(root, rel)?;
    if let Ok(meta) = fs::symlink_metadata(&path)
        && meta.is_dir()
    {
        return Err(format!("{rel}: is a directory"));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{rel}: {e}"))?;
    }
    fs::write(&path, content.as_bytes()).map_err(|e| format!("{rel}: {e}"))?;
    Ok(format!("wrote {} bytes to {rel}", content.len()))
}

fn tool_list(root: &Path, rel: &str) -> Result<String, String> {
    let path = resolve_in_project(root, rel)?;
    let meta = fs::metadata(&path).map_err(|e| format!("{rel}: {e}"))?;
    if !meta.is_dir() {
        return Err(format!("{rel}: not a directory"));
    }
    let mut entries: Vec<String> = Vec::new();
    for entry in fs::read_dir(&path).map_err(|e| format!("{rel}: {e}"))? {
        let entry = entry.map_err(|e| format!("{rel}: {e}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        entries.push(if is_dir { format!("{name}/") } else { name });
    }
    entries.sort();
    let total = entries.len();
    if entries.len() > MAX_LIST {
        entries.truncate(MAX_LIST);
    }
    let mut out = entries.join("\n");
    if total > MAX_LIST {
        out.push_str(&format!("\n[{} more entries]", total - MAX_LIST));
    }
    if out.is_empty() {
        out.push_str("(empty directory)");
    }
    Ok(out)
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn tool_run_command(root: &Path, command: &str, timeout: Duration) -> Result<String, String> {
    let n = TMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let base = std::env::temp_dir().join(format!("guard-agent-{}-{n}", std::process::id()));
    let out_path = base.with_extension("out");
    let err_path = base.with_extension("err");
    let out_file = fs::File::create(&out_path).map_err(|e| format!("temp output: {e}"))?;
    let err_file = fs::File::create(&err_path).map_err(|e| format!("temp output: {e}"))?;
    let out_for_child = out_file
        .try_clone()
        .map_err(|e| format!("temp output: {e}"))?;
    let err_for_child = err_file
        .try_clone()
        .map_err(|e| format!("temp output: {e}"))?;
    let spawned = Command::new("/bin/sh")
        .arg("-c")
        .arg(command)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_for_child))
        .stderr(Stdio::from(err_for_child))
        .spawn();
    drop((out_file, err_file));
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_file(&out_path);
            let _ = fs::remove_file(&err_path);
            return Err(format!("cannot run command: {e}"));
        }
    };
    let start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if start.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                timed_out = true;
                break None;
            }
        }
    };
    let stdout = fs::read(&out_path).unwrap_or_default();
    let stderr = fs::read(&err_path).unwrap_or_default();
    let _ = fs::remove_file(&out_path);
    let _ = fs::remove_file(&err_path);
    let mut out = String::new();
    if timed_out {
        out.push_str(&format!(
            "timed out after {}s; command killed\n",
            timeout.as_secs()
        ));
    } else if let Some(s) = status {
        use std::os::unix::process::ExitStatusExt;
        let code = s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0));
        out.push_str(&format!("exit={code}\n"));
    }
    if !stdout.is_empty() {
        out.push_str("--- stdout\n");
        out.push_str(&clip_bytes(&stdout, MAX_TOOL_OUTPUT));
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }
    if !stderr.is_empty() {
        out.push_str("--- stderr\n");
        out.push_str(&clip_bytes(&stderr, MAX_TOOL_OUTPUT));
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }
    Ok(out)
}

fn snippet(s: &str) -> String {
    let flat: String = s.chars().take(400).collect();
    if s.chars().count() > 400 {
        format!("{flat}…")
    } else {
        flat
    }
}

fn call_model(url: &str, body: &Value) -> Result<Value, String> {
    let endpoint = endpoint_url(url);
    let payload = serde_json::to_vec(body).map_err(|e| format!("model request: {e}"))?;
    let mut child = Command::new("curl")
        .args([
            "-sS",
            "--fail-with-body",
            "--connect-timeout",
            "10",
            "--max-time",
            "300",
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            &endpoint,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run curl to call the model server: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&payload);
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("waiting for model request: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let text = String::from_utf8_lossy(&out.stdout);
        let detail = if text.trim().is_empty() {
            err.trim().to_string()
        } else {
            format!("{} {}", err.trim(), snippet(text.trim()))
        };
        return Err(format!("model request failed ({}): {detail}", out.status));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| {
        format!(
            "model response is not JSON: {e}: {}",
            snippet(&String::from_utf8_lossy(&out.stdout))
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_options_task_url_and_host() {
        let a = parse_args_with(
            &args(&[
                "--url",
                "http://127.0.0.1:11434/v1",
                "--model",
                "qwen",
                "--max-steps",
                "4",
                "fix",
                "the",
                "test",
            ]),
            DEFAULT_URL,
            DEFAULT_MODEL,
        )
        .unwrap();
        assert_eq!(a.url, "http://127.0.0.1:11434/v1");
        assert_eq!(a.model, "qwen");
        assert_eq!(a.max_steps, 4);
        assert_eq!(a.task, "fix the test");
        let a2 =
            parse_args_with(&args(&["--", "--not-a-flag"]), DEFAULT_URL, DEFAULT_MODEL).unwrap();
        assert_eq!(a2.task, "--not-a-flag");
        assert!(parse_args_with(&args(&[]), DEFAULT_URL, DEFAULT_MODEL).is_err());
        assert!(parse_args_with(&args(&["--wat", "x"]), DEFAULT_URL, DEFAULT_MODEL).is_err());
        assert!(
            parse_args_with(
                &args(&["--max-steps", "0", "x"]),
                DEFAULT_URL,
                DEFAULT_MODEL
            )
            .is_err()
        );
        assert!(parse_args_with(&args(&["--url"]), DEFAULT_URL, DEFAULT_MODEL).is_err());

        assert_eq!(url_host("http://127.0.0.1:11434/v1").unwrap(), "127.0.0.1");
        assert_eq!(
            url_host("https://llm.company.example/v1").unwrap(),
            "llm.company.example"
        );
        assert_eq!(url_host("http://[::1]:11434/v1").unwrap(), "::1");
        assert_eq!(url_host("http://LOCALHOST.:8080").unwrap(), "localhost");
        assert!(url_host("ftp://x").is_err());
        assert!(url_host("http://user:pass@host/v1").is_err());
        assert!(url_host("http:///v1").is_err());

        assert_eq!(
            endpoint_url("http://127.0.0.1:11434/v1/"),
            "http://127.0.0.1:11434/v1/chat/completions"
        );
        assert_eq!(
            endpoint_url("http://127.0.0.1:11434/v1/chat/completions"),
            "http://127.0.0.1:11434/v1/chat/completions"
        );
    }

    #[test]
    fn tool_calls_parse_and_bad_arguments_become_tool_errors() {
        let msg = json!({
            "role": "assistant",
            "content": null,
            "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "write_file", "arguments": "{\"path\":\"a.txt\",\"content\":\"hi\"}"}},
                {"function": {"name": "read_file", "arguments": "{bad json"}}
            ]
        });
        let calls = parse_tool_calls(&msg, 2).unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].id, "c1");
        assert_eq!(calls[0].name, "write_file");
        assert_eq!(calls[1].id, "call_2_1");
        let d = tempfile::tempdir().unwrap();
        assert!(
            execute_tool(d.path(), &calls[1])
                .unwrap_err()
                .contains("not valid JSON")
        );
        let plain = parse_tool_calls(&json!({"content": "hi"}), 1).unwrap();
        assert!(plain.is_empty());
    }

    #[test]
    fn tools_read_write_list_and_refuse_escape() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let call = |name: &str, arguments: Value| ToolCall {
            id: "x".into(),
            name: name.into(),
            arguments,
        };
        assert!(
            execute_tool(
                root,
                &call(
                    "write_file",
                    json!({"path": "src/a.txt", "content": "hello"})
                )
            )
            .unwrap()
            .contains("5 bytes")
        );
        assert_eq!(tool_read(root, "src/a.txt").unwrap(), "hello");
        assert!(tool_list(root, ".").unwrap().contains("src/"));
        assert!(tool_list(root, "src").unwrap().contains("a.txt"));
        // Missing parents are created inside the project.
        execute_tool(
            root,
            &call(
                "write_file",
                json!({"path": "deep/dir/b.txt", "content": "b"}),
            ),
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(root.join("deep/dir/b.txt")).unwrap(),
            "b"
        );
        // Escapes are refused: absolute, parent, symlink outside.
        for bad in ["/etc/passwd", "../escape.txt", "a/../../escape.txt", ""] {
            assert!(resolve_in_project(root, bad).is_err(), "{bad}");
        }
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret"), "x").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("link")).unwrap();
        let e = resolve_in_project(root, "link/secret").unwrap_err();
        assert!(e.contains("escapes"), "{e}");
        let e = resolve_in_project(root, "link/new.txt").unwrap_err();
        assert!(e.contains("escapes"), "{e}");
        // Unknown tool and missing args are errors, not panics.
        assert!(
            execute_tool(root, &call("nope", json!({})))
                .unwrap_err()
                .contains("unknown tool")
        );
        assert!(
            execute_tool(root, &call("read_file", json!({})))
                .unwrap_err()
                .contains("missing")
        );
        assert!(
            execute_tool(root, &call("write_file", json!({"path": "x"})))
                .unwrap_err()
                .contains("missing")
        );
    }

    #[test]
    fn run_command_captures_output_and_times_out() {
        let d = tempfile::tempdir().unwrap();
        let out = tool_run_command(
            d.path(),
            "printf hi; printf err >&2; exit 3",
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(out.contains("exit=3"), "{out}");
        assert!(out.contains("--- stdout\nhi"), "{out}");
        assert!(out.contains("--- stderr\nerr"), "{out}");
        let out2 =
            tool_run_command(d.path(), "echo ok > made.txt", Duration::from_secs(5)).unwrap();
        assert!(out2.contains("exit=0"), "{out2}");
        assert_eq!(
            fs::read_to_string(d.path().join("made.txt"))
                .unwrap()
                .trim(),
            "ok"
        );
        let timed = tool_run_command(d.path(), "sleep 5", Duration::from_millis(200)).unwrap();
        assert!(timed.contains("timed out"), "{timed}");
    }
}
