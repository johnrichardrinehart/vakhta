use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;
use vakhta_client::{VakhtaClient, post_raw_bytes_with_headers};

const MAX_READ_BYTES: usize = 256 * 1024;
const MAX_EXEC_OUTPUT_BYTES: usize = 256 * 1024;
const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 60;
const MAX_EXEC_TIMEOUT_SECS: u64 = 300;
const MAX_BINARY_CAS_BYTES: usize = 10 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ExternalMcpServerSpec {
    pub name: String,
    pub command: String,
}

impl ExternalMcpServerSpec {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let Some((name, cmd)) = raw.split_once('=') else {
            return Err(format!(
                "invalid --mcp-server '{raw}'; expected NAME=COMMAND"
            ));
        };
        let name = name.trim();
        let cmd = cmd.trim();
        if name.is_empty() || cmd.is_empty() {
            return Err(format!(
                "invalid --mcp-server '{raw}'; both NAME and COMMAND must be non-empty"
            ));
        }
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(format!(
                "invalid MCP server name '{name}'; use [a-zA-Z0-9_-]"
            ));
        }
        Ok(Self {
            name: name.to_string(),
            command: cmd.to_string(),
        })
    }
}

struct ChildMcpClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl ChildMcpClient {
    async fn spawn(command: &str) -> Result<Self, String> {
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg(command)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("spawn external MCP server '{command}': {e}"))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "external MCP server missing stdin".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "external MCP server missing stdout".to_string())?;
        let mut client = Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            next_id: 1,
        };
        let _ = client
            .request(
                "initialize",
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "vakhta-runner", "version": "0.1.0" }
                }),
            )
            .await?;
        client
            .notify("notifications/initialized", json!({}))
            .await?;
        Ok(client)
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    async fn notify(&mut self, method: &str, params: Value) -> Result<(), String> {
        let line = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }))
        .map_err(|e| e.to_string())?;
        self.stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        self.stdin
            .write_all(b"\n")
            .await
            .map_err(|e| e.to_string())?;
        self.stdin.flush().await.map_err(|e| e.to_string())
    }

    async fn request(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let line = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))
        .map_err(|e| e.to_string())?;
        self.stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        self.stdin
            .write_all(b"\n")
            .await
            .map_err(|e| e.to_string())?;
        self.stdin.flush().await.map_err(|e| e.to_string())?;

        tokio::time::timeout(Duration::from_secs(30), async {
            let mut buf = String::new();
            loop {
                buf.clear();
                let n = self
                    .stdout
                    .read_line(&mut buf)
                    .await
                    .map_err(|e| format!("read external MCP stdout: {e}"))?;
                if n == 0 {
                    return Err("external MCP server closed stdout".to_string());
                }
                let trimmed = buf.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
                    continue;
                };
                if val.get("id").and_then(Value::as_u64) == Some(id) {
                    if let Some(err) = val.get("error") {
                        return Err(err.to_string());
                    }
                    return Ok(val.get("result").cloned().unwrap_or(Value::Null));
                }
            }
        })
        .await
        .map_err(|_| format!("external MCP server timed out on {method}"))?
    }
}

/// Host MCP server and aggregator executed on `vakhta-runner` over mTLS.
#[derive(Clone)]
pub struct HostMcpRouter {
    host_id: String,
    external_specs: Arc<BTreeMap<String, ExternalMcpServerSpec>>,
    external_clients: Arc<Mutex<BTreeMap<String, Arc<Mutex<ChildMcpClient>>>>>,
}

impl HostMcpRouter {
    pub fn new(host_id: String, specs: Vec<ExternalMcpServerSpec>) -> Self {
        let mut map = BTreeMap::new();
        for spec in specs {
            map.insert(spec.name.clone(), spec);
        }
        Self {
            host_id,
            external_specs: Arc::new(map),
            external_clients: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub async fn handle_jsonrpc(
        &self,
        rpc: &Value,
        cas_ctx: Option<(&VakhtaClient, &[(&str, String)])>,
    ) -> Value {
        let id = rpc.get("id").cloned().unwrap_or(Value::Null);
        let Some(method) = rpc.get("method").and_then(Value::as_str) else {
            return jsonrpc_error(id, -32600, "invalid JSON-RPC request: missing method");
        };
        let params = rpc.get("params").cloned().unwrap_or_else(|| json!({}));

        match method {
            "initialize" => jsonrpc_ok(
                id,
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false }
                    },
                    "serverInfo": {
                        "name": format!("vakhta-runner-mcp-{}", self.host_id),
                        "version": "0.1.0"
                    }
                }),
            ),
            "ping" => jsonrpc_ok(id, json!({})),
            "tools/list" => {
                let mut tools = builtin_tool_definitions();
                for name in self.external_specs.keys() {
                    if let Ok(ext_tools) = self.list_external_tools(name).await {
                        tools.extend(ext_tools);
                    }
                }
                jsonrpc_ok(id, json!({ "tools": tools }))
            }
            "tools/call" => {
                let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                    return jsonrpc_error(id, -32602, "tools/call missing params.name");
                };
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match self.call_tool(tool_name, &args, cas_ctx).await {
                    Ok(result) => jsonrpc_ok(id, result),
                    Err(err) => jsonrpc_ok(
                        id,
                        json!({
                            "isError": true,
                            "content": [{ "type": "text", "text": err }]
                        }),
                    ),
                }
            }
            "resources/read" => {
                let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                    return jsonrpc_error(id, -32602, "resources/read missing params.uri");
                };
                let path = uri.strip_prefix("file://").unwrap_or(uri);
                match tool_fs_read(&json!({ "path": path }), cas_ctx).await {
                    Ok(res) => jsonrpc_ok(
                        id,
                        json!({
                            "contents": [{
                                "uri": uri,
                                "text": res["content"][0]["text"].as_str().unwrap_or("")
                            }]
                        }),
                    ),
                    Err(err) => jsonrpc_error(id, -32002, &err),
                }
            }
            other => jsonrpc_error(id, -32601, &format!("unsupported MCP method '{other}'")),
        }
    }

    async fn get_or_spawn_external(
        &self,
        name: &str,
    ) -> Result<Arc<Mutex<ChildMcpClient>>, String> {
        let Some(spec) = self.external_specs.get(name) else {
            return Err(format!("unknown external MCP server '{name}'"));
        };
        let existing = {
            let map = self.external_clients.lock().await;
            map.get(name).cloned()
        };
        if let Some(arc) = existing {
            let mut guard = arc.lock().await;
            if guard.is_alive() {
                drop(guard);
                return Ok(arc);
            }
        }
        let spawned = ChildMcpClient::spawn(&spec.command).await?;
        let arc = Arc::new(Mutex::new(spawned));
        let mut map = self.external_clients.lock().await;
        map.insert(name.to_string(), Arc::clone(&arc));
        Ok(arc)
    }

    async fn list_external_tools(&self, name: &str) -> Result<Vec<Value>, String> {
        let client = self.get_or_spawn_external(name).await?;
        let mut guard = client.lock().await;
        let res = guard.request("tools/list", json!({})).await?;
        let mut prefixed = Vec::new();
        if let Some(arr) = res.get("tools").and_then(Value::as_array) {
            for item in arr {
                let mut cloned = item.clone();
                if let Some(raw_name) = cloned.get("name").and_then(Value::as_str) {
                    cloned["name"] = Value::String(format!("{name}__{raw_name}"));
                }
                prefixed.push(cloned);
            }
        }
        Ok(prefixed)
    }

    async fn call_tool(
        &self,
        tool_name: &str,
        args: &Value,
        cas_ctx: Option<(&VakhtaClient, &[(&str, String)])>,
    ) -> Result<Value, String> {
        match tool_name {
            "host_exec" => tool_host_exec(args).await,
            "host_fs_read" => tool_fs_read(args, cas_ctx).await,
            "host_fs_write" => tool_fs_write(args).await,
            "host_fs_edit" => tool_fs_edit(args).await,
            "host_fs_list" => tool_fs_list(args).await,
            "host_fs_search" => tool_fs_search(args).await,
            other => {
                if let Some((server_name, inner_tool)) = other.split_once("__") {
                    let client = self.get_or_spawn_external(server_name).await?;
                    let mut guard = client.lock().await;
                    guard
                        .request(
                            "tools/call",
                            json!({ "name": inner_tool, "arguments": args }),
                        )
                        .await
                } else {
                    Err(format!("unknown host MCP tool '{other}'"))
                }
            }
        }
    }
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

pub fn builtin_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "host_exec",
            "description": "Execute a shell command on the remote vakhta runner host.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "Shell command executed with /bin/sh -c" },
                    "cwd": { "type": "string", "description": "Optional working directory" },
                    "timeout_secs": { "type": "integer", "description": "Timeout in seconds (default 60, max 300)" }
                },
                "required": ["command"]
            }
        }),
        json!({
            "name": "host_fs_read",
            "description": "Read a text file (with optional line offset/limit) or image file from the remote host.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Absolute or relative file path on the remote host" },
                    "offset": { "type": "integer", "description": "1-based starting line number for text files" },
                    "limit": { "type": "integer", "description": "Maximum number of lines to read" }
                },
                "required": ["path"]
            }
        }),
        json!({
            "name": "host_fs_write",
            "description": "Write or replace a text file on the remote host.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Destination file path on the remote host" },
                    "content": { "type": "string", "description": "Full text content to write" },
                    "create_dirs": { "type": "boolean", "description": "Create missing parent directories (default true)" }
                },
                "required": ["path", "content"]
            }
        }),
        json!({
            "name": "host_fs_edit",
            "description": "Apply an exact string replacement to a file on the remote host.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Target file path on the remote host" },
                    "old_text": { "type": "string", "description": "Exact text to replace" },
                    "new_text": { "type": "string", "description": "Replacement text" },
                    "replace_all": { "type": "boolean", "description": "Replace all occurrences (default false)" }
                },
                "required": ["path", "old_text", "new_text"]
            }
        }),
        json!({
            "name": "host_fs_list",
            "description": "List directory entries on the remote host.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Directory path on the remote host (default '.')" },
                    "max_entries": { "type": "integer", "description": "Maximum entries to return (default 200)" }
                }
            }
        }),
        json!({
            "name": "host_fs_search",
            "description": "Recursively search filenames or line substrings on the remote host.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Root search directory (default '.')" },
                    "pattern": { "type": "string", "description": "Substring to search inside file contents" },
                    "name_contains": { "type": "string", "description": "Filter by filename substring" },
                    "max_results": { "type": "integer", "description": "Maximum matches to return (default 100)" }
                }
            }
        }),
    ]
}

fn detect_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(b"\xff\xd8\xff") {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn truncate_utf8_with_marker(s: &mut String, max_bytes: usize) {
    if s.len() > max_bytes {
        let boundary = floor_char_boundary(s, max_bytes);
        s.truncate(boundary);
        s.push_str("\n... [truncated]");
    }
}

async fn tool_host_exec(args: &Value) -> Result<Value, String> {
    let command = args
        .get("command")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "host_exec requires non-empty command".to_string())?;
    let timeout_secs = args
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS)
        .clamp(1, MAX_EXEC_TIMEOUT_SECS);
    let cwd = args.get("cwd").and_then(Value::as_str);

    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(command)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(dir) = cwd.filter(|d| !d.trim().is_empty()) {
        cmd.current_dir(dir);
    }

    let output = tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output())
        .await
        .map_err(|_| format!("command timed out after {timeout_secs}s"))?
        .map_err(|e| format!("failed to execute command: {e}"))?;

    let exit_code = output.status.code().unwrap_or(-1);
    let mut combined = String::new();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stdout.is_empty() {
        combined.push_str(&stdout);
    }
    if !stderr.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&stderr);
    }
    truncate_utf8_with_marker(&mut combined, MAX_EXEC_OUTPUT_BYTES);
    if combined.is_empty() {
        combined = format!("(exit code {exit_code})");
    }

    Ok(json!({
        "isError": exit_code != 0,
        "exit_code": exit_code,
        "content": [{ "type": "text", "text": combined }]
    }))
}

async fn tool_fs_read(
    args: &Value,
    cas_ctx: Option<(&VakhtaClient, &[(&str, String)])>,
) -> Result<Value, String> {
    let path_str = args
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "host_fs_read requires path".to_string())?;
    let bytes = tokio::fs::read(path_str)
        .await
        .map_err(|e| format!("read '{path_str}': {e}"))?;

    if let Some(mime) = detect_image_mime(&bytes) {
        if bytes.len() > MAX_BINARY_CAS_BYTES {
            return Err(format!(
                "image '{path_str}' exceeds {MAX_BINARY_CAS_BYTES} byte limit"
            ));
        }
        let data = if let Some((client, headers)) = cas_ctx {
            if let Ok(resp) = post_raw_bytes_with_headers(
                client,
                "/v1/cas",
                "application/octet-stream",
                bytes.clone(),
                headers,
            )
            .await
            {
                resp.get("blob_ref")
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                    .unwrap_or_else(|| {
                        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bytes)
                    })
            } else {
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bytes)
            }
        } else {
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bytes)
        };
        return Ok(json!({
            "content": [
                { "type": "text", "text": format!("Read image '{path_str}' ({mime}, {} bytes)", bytes.len()) },
                { "type": "image", "data": data, "mimeType": mime }
            ]
        }));
    }

    let text = String::from_utf8_lossy(&bytes);
    let offset = args
        .get("offset")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        .max(1) as usize;
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(2000)
        .clamp(1, 5000) as usize;

    let mut slice: String = text
        .lines()
        .skip(offset - 1)
        .take(limit)
        .collect::<Vec<_>>()
        .join("\n");
    truncate_utf8_with_marker(&mut slice, MAX_READ_BYTES);
    Ok(json!({
        "content": [{ "type": "text", "text": slice }]
    }))
}

async fn tool_fs_write(args: &Value) -> Result<Value, String> {
    let path_str = args
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "host_fs_write requires path".to_string())?;
    let content = args
        .get("content")
        .and_then(Value::as_str)
        .ok_or_else(|| "host_fs_write requires content".to_string())?;
    let create_dirs = args
        .get("create_dirs")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let path = Path::new(path_str);
    if create_dirs {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                tokio::fs::create_dir_all(parent)
                    .await
                    .map_err(|e| format!("create parent dirs for '{path_str}': {e}"))?;
            }
        }
    }
    tokio::fs::write(path, content.as_bytes())
        .await
        .map_err(|e| format!("write '{path_str}': {e}"))?;
    Ok(json!({
        "content": [{ "type": "text", "text": format!("Wrote {} bytes to {path_str}", content.len()) }]
    }))
}

async fn tool_fs_edit(args: &Value) -> Result<Value, String> {
    let path_str = args
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "host_fs_edit requires path".to_string())?;
    let old_text = args
        .get("old_text")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "host_fs_edit requires non-empty old_text".to_string())?;
    let new_text = args
        .get("new_text")
        .and_then(Value::as_str)
        .ok_or_else(|| "host_fs_edit requires new_text".to_string())?;
    let replace_all = args
        .get("replace_all")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let existing = tokio::fs::read_to_string(path_str)
        .await
        .map_err(|e| format!("read '{path_str}': {e}"))?;
    let matches = existing.matches(old_text).count();
    if matches == 0 {
        return Err(format!("old_text not found in '{path_str}'"));
    }
    if matches > 1 && !replace_all {
        return Err(format!(
            "old_text matched {matches} times in '{path_str}'; pass replace_all=true or include more context"
        ));
    }
    let updated = if replace_all {
        existing.replace(old_text, new_text)
    } else {
        existing.replacen(old_text, new_text, 1)
    };
    tokio::fs::write(path_str, updated.as_bytes())
        .await
        .map_err(|e| format!("write '{path_str}': {e}"))?;
    Ok(json!({
        "content": [{ "type": "text", "text": format!("Replaced {matches} occurrence(s) in {path_str}") }]
    }))
}

async fn tool_fs_list(args: &Value) -> Result<Value, String> {
    let path_str = args
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(".");
    let max_entries = args
        .get("max_entries")
        .and_then(Value::as_u64)
        .unwrap_or(200)
        .clamp(1, 2000) as usize;

    let path = PathBuf::from(path_str);
    let lines = tokio::task::spawn_blocking(move || -> Result<Vec<String>, String> {
        let mut entries: Vec<String> = Vec::new();
        let read_dir =
            fs::read_dir(&path).map_err(|e| format!("list '{}': {e}", path.display()))?;
        for entry in read_dir.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let meta = fs::symlink_metadata(entry.path()).ok();
            let kind = meta
                .as_ref()
                .map(|m| {
                    if m.is_dir() {
                        "dir"
                    } else if m.file_type().is_symlink() {
                        "symlink"
                    } else {
                        "file"
                    }
                })
                .unwrap_or("other");
            let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            entries.push(format!("{kind}\t{size}\t{name}"));
        }
        entries.sort();
        entries.truncate(max_entries);
        Ok(entries)
    })
    .await
    .map_err(|e| e.to_string())??;

    Ok(json!({
        "content": [{ "type": "text", "text": lines.join("\n") }]
    }))
}

async fn tool_fs_search(args: &Value) -> Result<Value, String> {
    let root = PathBuf::from(
        args.get("path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("."),
    );
    let pattern = args
        .get("pattern")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let name_contains = args
        .get("name_contains")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let max_results = args
        .get("max_results")
        .and_then(Value::as_u64)
        .unwrap_or(100)
        .clamp(1, 1000) as usize;

    let hits = tokio::task::spawn_blocking(move || -> Result<Vec<String>, String> {
        let mut results = Vec::new();
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            if results.len() >= max_results {
                break;
            }
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                if results.len() >= max_results {
                    break;
                }
                let path = entry.path();
                let fname = entry.file_name().to_string_lossy().into_owned();
                if fname == ".git" || fname == "target" || fname == "node_modules" {
                    continue;
                }
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_dir() {
                    stack.push(path);
                    continue;
                }
                if !ft.is_file() {
                    continue;
                }
                if let Some(ref nf) = name_contains {
                    if !fname.contains(nf.as_str()) {
                        continue;
                    }
                }
                if let Some(ref pat) = pattern {
                    if let Ok(meta) = entry.metadata() {
                        if meta.len() > 2 * 1024 * 1024 {
                            continue;
                        }
                    }
                    if let Ok(content) = fs::read_to_string(&path) {
                        for (idx, line) in content.lines().enumerate() {
                            if line.contains(pat.as_str()) {
                                results.push(format!("{}:{}:{}", path.display(), idx + 1, line));
                                if results.len() >= max_results {
                                    break;
                                }
                            }
                        }
                    }
                } else {
                    results.push(path.display().to_string());
                }
            }
        }
        Ok(results)
    })
    .await
    .map_err(|e| e.to_string())??;

    Ok(json!({
        "content": [{ "type": "text", "text": hits.join("\n") }]
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn builtin_host_mcp_tools_list_read_write_edit_search_and_exec() {
        let tmp = std::env::temp_dir().join(format!(
            "vakhta-mcp-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let router = HostMcpRouter::new("test-host".to_string(), Vec::new());

        let list_resp = router
            .handle_jsonrpc(
                &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
                None,
            )
            .await;
        let tools = list_resp["result"]["tools"].as_array().expect("tools");
        assert!(tools.iter().any(|t| t["name"] == "host_exec"));
        assert!(tools.iter().any(|t| t["name"] == "host_fs_read"));
        assert!(tools.iter().any(|t| t["name"] == "host_fs_edit"));

        let file_path = tmp.join("hello.txt");
        let w = router
            .handle_jsonrpc(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "host_fs_write",
                        "arguments": { "path": file_path, "content": "alpha\nbeta\n" }
                    }
                }),
                None,
            )
            .await;
        assert!(w["result"]["isError"].is_null());

        let e = router
            .handle_jsonrpc(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "host_fs_edit",
                        "arguments": { "path": file_path, "old_text": "beta", "new_text": "gamma" }
                    }
                }),
                None,
            )
            .await;
        assert!(e["result"]["isError"].is_null());

        let r = router
            .handle_jsonrpc(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": { "name": "host_fs_read", "arguments": { "path": file_path } }
                }),
                None,
            )
            .await;
        assert_eq!(r["result"]["content"][0]["text"], "alpha\ngamma");

        let s = router
            .handle_jsonrpc(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": { "name": "host_fs_search", "arguments": { "path": tmp, "pattern": "gamma" } }
                }),
                None,
            )
            .await;
        assert!(
            s["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("hello.txt:2:gamma")
        );

        let ex = router
            .handle_jsonrpc(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": { "name": "host_exec", "arguments": { "command": "printf mcp-ok" } }
                }),
                None,
            )
            .await;
        assert_eq!(ex["result"]["exit_code"], 0);
        assert_eq!(ex["result"]["content"][0]["text"], "mcp-ok");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn utf8_truncation_across_exec_and_read_limits_never_panics() {
        // Multi-byte UTF-8 characters (4-byte '🦀', 3-byte '日', 2-byte 'é') straddling
        // MAX_EXEC_OUTPUT_BYTES and MAX_READ_BYTES boundaries must truncate cleanly.
        for (limit, ch) in [
            (MAX_EXEC_OUTPUT_BYTES, '🦀'),
            (MAX_READ_BYTES, '日'),
            (MAX_READ_BYTES, 'é'),
        ] {
            for pad in 0..ch.len_utf8() {
                let mut s = "a".repeat(limit.saturating_sub(pad));
                s.push(ch);
                s.push_str("tail");
                truncate_utf8_with_marker(&mut s, limit);
                assert!(s.ends_with("\n... [truncated]"));
                let prefix = s.strip_suffix("\n... [truncated]").unwrap();
                assert!(prefix.len() <= limit);
            }
        }

        // End-to-end host_fs_read with multi-byte UTF-8 straddling MAX_READ_BYTES.
        let tmp = std::env::temp_dir().join(format!(
            "vakhta-mcp-utf8-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let utf8_file = tmp.join("big-utf8.txt");
        let mut payload = "a".repeat(MAX_READ_BYTES - 1);
        payload.push_str("🦀🦀overflow");
        fs::write(&utf8_file, payload.as_bytes()).unwrap();

        let router = HostMcpRouter::new("test-host".to_string(), Vec::new());
        let read_resp = router
            .handle_jsonrpc(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "host_fs_read",
                        "arguments": { "path": utf8_file }
                    }
                }),
                None,
            )
            .await;
        let read_text = read_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("read text");
        assert!(read_text.ends_with("\n... [truncated]"));

        // End-to-end host_exec emitting multi-byte UTF-8 straddling MAX_EXEC_OUTPUT_BYTES.
        let exec_resp = router
            .handle_jsonrpc(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "host_exec",
                        "arguments": { "command": format!("cat '{}'", utf8_file.display()) }
                    }
                }),
                None,
            )
            .await;
        assert_eq!(exec_resp["result"]["exit_code"], 0);
        let exec_text = exec_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("exec text");
        assert!(exec_text.ends_with("\n... [truncated]"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
