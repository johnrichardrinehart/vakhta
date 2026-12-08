use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use reqwest::Method;
use serde_json::{Value, json};
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};
use vakhta_client::{VakhtaClient, send_json_request_with_headers};
use vakhta_core::session::{DeltaKind, StreamChunkKind};

const MAX_TOOL_SUMMARY_CHARS: usize = 240;
const COALESCE_FLUSH_BYTES: usize = 512;
const COALESCE_FLUSH_INTERVAL: Duration = Duration::from_millis(50);

/// Built-in psi Lua extension that mirrors real-time turn tokens, thinking deltas,
/// tool calls, and tool responses into `VAKHTA_STREAM_PATH` as NDJSON.
pub const PSI_STREAM_EXTENSION_LUA: &str = r#"return function(psi)
  local path = os.getenv("VAKHTA_STREAM_PATH")
  if not path or path == "" then
    return
  end
  local fh = io.open(path, "a")
  if not fh then
    return
  end
  local function emit(event_name, data)
    local ok, line = pcall(psi.json_encode, {
      event = event_name,
      data = data or {},
    })
    if ok and line then
      fh:write(line .. "\n")
      fh:flush()
    end
  end

  if psi.render and psi.render.register_hook then
    psi.render.register_hook("thinking-delta", function(p)
      if p and p.text and p.text ~= "" then
        emit("thinking_delta", { text = p.text })
      end
      return nil
    end)
    psi.render.register_hook("assistant-text", function(p)
      if p and p.text and p.text ~= "" then
        emit("assistant_text_delta", { text = p.text })
      end
      return nil
    end)
    psi.render.register_hook("tool-call", function(p)
      emit("tool_call", {
        id = p and p.id or "",
        tool = p and p.tool or "",
        input = p and p.input or {},
      })
      return nil
    end)
    psi.render.register_hook("tool-result", function(p)
      emit("tool_result", {
        id = p and p.id or "",
        tool = p and p.tool or "",
        result = p and p.result or {},
      })
      return nil
    end)
  end

  if psi.events and psi.events.on then
    psi.events.on("tool-call-delta", function(p)
      if p and p.partial_json and p.partial_json ~= "" then
        emit("tool_call_delta", {
          id = p.id or "",
          text = p.partial_json,
        })
      end
    end)
  end
end
"#;

/// Ensure the embedded psi streaming Lua extension exists inside `session_dir/.vakhta-psi-ext`.
pub async fn ensure_psi_stream_extension(session_dir: &Path) -> std::io::Result<PathBuf> {
    let ext_dir = session_dir.join(".vakhta-psi-ext");
    fs::create_dir_all(&ext_dir).await?;
    let ext_path = ext_dir.join("vakhta_stream.lua");
    let needs_write = match fs::read_to_string(&ext_path).await {
        Ok(existing) => existing != PSI_STREAM_EXTENSION_LUA,
        Err(_) => true,
    };
    if needs_write {
        fs::write(&ext_path, PSI_STREAM_EXTENSION_LUA).await?;
    }
    Ok(ext_dir)
}

/// Build the per-turn ephemeral NDJSON stream path inside `session_dir`.
pub fn turn_stream_path(session_dir: &Path, session_id: &str, request_id: &str) -> PathBuf {
    let clean_sid: String = session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let clean_req: String = request_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    session_dir.join(format!(".stream-{clean_sid}-{clean_req}.ndjson"))
}

#[derive(Debug, Clone, PartialEq)]
pub enum ParsedPsiEvent {
    ThinkingDelta(String),
    AssistantTextDelta(String),
    ToolCallDelta {
        id: String,
        text: String,
    },
    ToolCall {
        id: String,
        tool: String,
        input: Value,
    },
    ToolResult {
        id: String,
        tool: String,
        result: Value,
    },
}

pub fn parse_psi_stream_line(line: &str) -> Option<ParsedPsiEvent> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let val: Value = serde_json::from_str(trimmed).ok()?;
    let event = val.get("event").and_then(Value::as_str)?;
    let data = val.get("data").unwrap_or(&Value::Null);
    match event {
        "thinking_delta" => {
            let text = data.get("text").and_then(Value::as_str)?;
            if text.is_empty() {
                None
            } else {
                Some(ParsedPsiEvent::ThinkingDelta(text.to_string()))
            }
        }
        "assistant_text_delta" => {
            let text = data.get("text").and_then(Value::as_str)?;
            if text.is_empty() {
                None
            } else {
                Some(ParsedPsiEvent::AssistantTextDelta(text.to_string()))
            }
        }
        "tool_call_delta" => {
            let text = data.get("text").and_then(Value::as_str)?;
            if text.is_empty() {
                return None;
            }
            let id = data
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            Some(ParsedPsiEvent::ToolCallDelta {
                id,
                text: text.to_string(),
            })
        }
        "tool_call" => Some(ParsedPsiEvent::ToolCall {
            id: data
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            tool: data
                .get("tool")
                .and_then(Value::as_str)
                .unwrap_or("tool")
                .to_string(),
            input: data.get("input").cloned().unwrap_or(Value::Null),
        }),
        "tool_result" => Some(ParsedPsiEvent::ToolResult {
            id: data
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            tool: data
                .get("tool")
                .and_then(Value::as_str)
                .unwrap_or("tool")
                .to_string(),
            result: data.get("result").cloned().unwrap_or(Value::Null),
        }),
        _ => None,
    }
}

fn truncate_inline(text: &str, max_chars: usize) -> String {
    let single_line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for (count, ch) in single_line.chars().enumerate() {
        if count >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

pub fn format_tool_call_summary_and_artifact(tool: &str, input: &Value) -> (String, String) {
    let summary_detail = match tool {
        "bash" => input
            .get("command")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        "read" | "write" | "edit" | "ls" => input
            .get("path")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        "grep" => {
            let pat = input.get("pattern").and_then(Value::as_str).unwrap_or("");
            let path = input.get("path").and_then(Value::as_str).unwrap_or(".");
            Some(format!("{pat} in {path}"))
        }
        "find" => input
            .get("pattern")
            .or_else(|| input.get("path"))
            .and_then(Value::as_str)
            .map(ToString::to_string),
        _ => None,
    };

    let raw_summary = match summary_detail {
        Some(detail) if !detail.trim().is_empty() => format!("{tool}: {detail}"),
        _ => format!("{tool} {input}"),
    };
    let summary = truncate_inline(&raw_summary, MAX_TOOL_SUMMARY_CHARS);

    let artifact = match tool {
        "bash" => input
            .get("command")
            .and_then(Value::as_str)
            .map(|cmd| format!("$ {cmd}"))
            .unwrap_or_else(|| {
                serde_json::to_string_pretty(input).unwrap_or_else(|_| input.to_string())
            }),
        _ => serde_json::to_string_pretty(input).unwrap_or_else(|_| input.to_string()),
    };
    (summary, artifact)
}

pub fn format_tool_result_summary_and_artifact(
    tool: &str,
    result: &Value,
) -> (String, String, bool) {
    let is_error = result
        .get("isError")
        .or_else(|| result.get("is_error"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || result
            .get("exitCode")
            .or_else(|| result.get("exit_code"))
            .and_then(Value::as_i64)
            .is_some_and(|code| code != 0);

    let text = extract_tool_result_text(result);
    let status = if is_error { "error" } else { "ok" };
    let preview = truncate_inline(
        &text,
        MAX_TOOL_SUMMARY_CHARS.saturating_sub(tool.len() + 16),
    );
    let summary = if preview.is_empty() {
        format!("{tool} ({status})")
    } else {
        format!("{tool} ({status}): {preview}")
    };
    (summary, text, is_error)
}

fn extract_tool_result_text(result: &Value) -> String {
    if let Some(s) = result.as_str() {
        return s.to_string();
    }
    if let Some(s) = result.get("output").and_then(Value::as_str) {
        return s.to_string();
    }
    if let Some(s) = result.get("raw").and_then(Value::as_str) {
        return s.to_string();
    }
    if let Some(content) = result.get("content") {
        if let Some(s) = content.as_str() {
            return s.to_string();
        }
        if let Some(arr) = content.as_array() {
            let parts: Vec<&str> = arr
                .iter()
                .filter_map(|item| item.get("text").and_then(Value::as_str))
                .collect();
            if !parts.is_empty() {
                return parts.join("\n");
            }
        }
    }
    let stdout = result.get("stdout").and_then(Value::as_str).unwrap_or("");
    let stderr = result.get("stderr").and_then(Value::as_str).unwrap_or("");
    if !stdout.is_empty() || !stderr.is_empty() {
        return match (stdout.is_empty(), stderr.is_empty()) {
            (false, true) => stdout.to_string(),
            (true, false) => stderr.to_string(),
            _ => format!("{stdout}\n{stderr}"),
        };
    }
    serde_json::to_string_pretty(result).unwrap_or_else(|_| result.to_string())
}

struct PendingChunk {
    kind: StreamChunkKind,
    tool_call_id: Option<String>,
    buf: String,
    started_at: Instant,
}

/// Coalesces rapid token deltas and posts live stream chunks and durable tool deltas to `vakhtad`.
pub struct TurnStreamPublisher {
    client: VakhtaClient,
    auth_headers: Vec<(&'static str, String)>,
    session_id: String,
    epoch: u64,
    request_id: String,
    host_id: String,
    pending: Option<PendingChunk>,
    pub streamed_any: bool,
    pub emitted_tool_deltas: usize,
    pub assistant_text: String,
    pub thinking_text: String,
}

impl TurnStreamPublisher {
    pub fn new(
        client: VakhtaClient,
        auth_headers: Vec<(&'static str, String)>,
        session_id: String,
        epoch: u64,
        request_id: String,
        host_id: String,
    ) -> Self {
        Self {
            client,
            auth_headers,
            session_id,
            epoch,
            request_id,
            host_id,
            pending: None,
            streamed_any: false,
            emitted_tool_deltas: 0,
            assistant_text: String::new(),
            thinking_text: String::new(),
        }
    }

    pub async fn emit_turn_start(&mut self, model: Option<&str>, tier: Option<&str>) {
        let mut payload = json!({ "host_id": self.host_id });
        if let Some(obj) = payload.as_object_mut() {
            if let Some(m) = model {
                obj.insert("model".to_string(), json!(m));
            }
            if let Some(t) = tier {
                obj.insert("tier".to_string(), json!(t));
            }
        }
        self.post_chunk(StreamChunkKind::TurnStart, None, None, None, payload)
            .await;
    }

    pub async fn emit_turn_end(&mut self, exit_code: i32) {
        self.flush().await;
        self.post_chunk(
            StreamChunkKind::TurnEnd,
            None,
            None,
            None,
            json!({ "host_id": self.host_id, "exit_code": exit_code }),
        )
        .await;
    }

    pub async fn push_text_chunk(
        &mut self,
        kind: StreamChunkKind,
        tool_call_id: Option<String>,
        text: &str,
    ) {
        if text.is_empty() {
            return;
        }
        self.streamed_any = true;
        let same_bucket = self
            .pending
            .as_ref()
            .is_some_and(|p| p.kind == kind && p.tool_call_id == tool_call_id);
        if !same_bucket {
            self.flush().await;
        }
        match self.pending.as_mut() {
            Some(p) => p.buf.push_str(text),
            None => {
                self.pending = Some(PendingChunk {
                    kind,
                    tool_call_id,
                    buf: text.to_string(),
                    started_at: Instant::now(),
                });
            }
        }
        let should_flush = self.pending.as_ref().is_some_and(|p| {
            p.buf.len() >= COALESCE_FLUSH_BYTES
                || p.buf.contains('\n')
                || p.started_at.elapsed() >= COALESCE_FLUSH_INTERVAL
        });
        if should_flush {
            self.flush().await;
        }
    }

    pub async fn flush_if_due(&mut self) {
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.started_at.elapsed() >= COALESCE_FLUSH_INTERVAL)
        {
            self.flush().await;
        }
    }

    pub async fn flush(&mut self) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        if pending.buf.is_empty() {
            return;
        }
        self.post_chunk(
            pending.kind,
            Some(pending.buf),
            pending.tool_call_id,
            None,
            json!({ "host_id": self.host_id }),
        )
        .await;
    }

    pub async fn emit_psi_event(&mut self, event: ParsedPsiEvent) {
        match event {
            ParsedPsiEvent::ThinkingDelta(text) => {
                self.thinking_text.push_str(&text);
                self.push_text_chunk(StreamChunkKind::ThinkingDelta, None, &text)
                    .await;
            }
            ParsedPsiEvent::AssistantTextDelta(text) => {
                self.assistant_text.push_str(&text);
                self.push_text_chunk(StreamChunkKind::AssistantTextDelta, None, &text)
                    .await;
            }
            ParsedPsiEvent::ToolCallDelta { id, text } => {
                let id_opt = if id.is_empty() { None } else { Some(id) };
                self.push_text_chunk(StreamChunkKind::ToolCallDelta, id_opt, &text)
                    .await;
            }
            ParsedPsiEvent::ToolCall { id, tool, input } => {
                self.flush().await;
                self.streamed_any = true;
                self.emitted_tool_deltas += 1;
                if !self.assistant_text.is_empty() && !self.assistant_text.ends_with("\n\n") {
                    self.assistant_text.push_str("\n\n");
                }
                let (summary, artifact) = format_tool_call_summary_and_artifact(&tool, &input);
                let _ = send_json_request_with_headers(
                    &self.client,
                    Method::POST,
                    &format!("/v1/sessions/{}/deltas", self.session_id),
                    Some(json!({
                        "epoch": self.epoch,
                        "kind": DeltaKind::ToolCall,
                        "summary": summary,
                        "artifact_text": artifact,
                        "payload": {
                            "host_id": self.host_id,
                            "request_id": self.request_id,
                            "tool_call_id": id,
                            "tool": tool,
                            "input": input,
                        },
                    })),
                    &self.auth_headers,
                )
                .await;
            }
            ParsedPsiEvent::ToolResult { id, tool, result } => {
                self.flush().await;
                self.streamed_any = true;
                let (summary, artifact, is_error) =
                    format_tool_result_summary_and_artifact(&tool, &result);
                let _ = send_json_request_with_headers(
                    &self.client,
                    Method::POST,
                    &format!("/v1/sessions/{}/deltas", self.session_id),
                    Some(json!({
                        "epoch": self.epoch,
                        "kind": DeltaKind::ToolResult,
                        "summary": summary,
                        "artifact_text": artifact,
                        "payload": {
                            "host_id": self.host_id,
                            "request_id": self.request_id,
                            "tool_call_id": id,
                            "tool": tool,
                            "is_error": is_error,
                        },
                    })),
                    &self.auth_headers,
                )
                .await;
            }
        }
    }

    async fn post_chunk(
        &self,
        kind: StreamChunkKind,
        text: Option<String>,
        tool_call_id: Option<String>,
        tool_name: Option<String>,
        payload: Value,
    ) {
        let mut body = serde_json::Map::new();
        body.insert("epoch".to_string(), json!(self.epoch));
        body.insert("request_id".to_string(), json!(self.request_id));
        body.insert("kind".to_string(), json!(kind));
        if let Some(t) = text {
            body.insert("text".to_string(), json!(t));
        }
        if let Some(id) = tool_call_id {
            body.insert("tool_call_id".to_string(), json!(id));
        }
        if let Some(name) = tool_name {
            body.insert("tool_name".to_string(), json!(name));
        }
        body.insert("payload".to_string(), payload);

        let _ = send_json_request_with_headers(
            &self.client,
            Method::POST,
            &format!("/v1/sessions/{}/stream", self.session_id),
            Some(Value::Object(body)),
            &self.auth_headers,
        )
        .await;
    }
}

/// Incremental NDJSON file tailer used to drain psi extension events while the child runs.
pub struct NdjsonTailer {
    path: PathBuf,
    offset: u64,
    partial: String,
}

impl NdjsonTailer {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            offset: 0,
            partial: String::new(),
        }
    }

    /// Read any newly appended complete lines from the NDJSON stream file.
    pub async fn read_new_events(&mut self) -> Vec<ParsedPsiEvent> {
        let Ok(mut file) = fs::File::open(&self.path).await else {
            return Vec::new();
        };
        if file.seek(SeekFrom::Start(self.offset)).await.is_err() {
            return Vec::new();
        }
        let mut buf = Vec::new();
        if file.read_to_end(&mut buf).await.is_err() || buf.is_empty() {
            return Vec::new();
        }
        self.offset = self.offset.saturating_add(buf.len() as u64);
        self.partial.push_str(&String::from_utf8_lossy(&buf));

        let mut events = Vec::new();
        while let Some(pos) = self.partial.find('\n') {
            let line = self.partial[..pos].to_string();
            self.partial.drain(..=pos);
            if let Some(ev) = parse_psi_stream_line(&line) {
                events.push(ev);
            }
        }
        events
    }

    /// Flush any trailing incomplete line after the writer process exits.
    pub async fn drain_final(&mut self) -> Vec<ParsedPsiEvent> {
        let mut events = self.read_new_events().await;
        if !self.partial.trim().is_empty() {
            if let Some(ev) = parse_psi_stream_line(&self.partial) {
                events.push(ev);
            }
            self.partial.clear();
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_psi_ndjson_stream_events() {
        assert_eq!(
            parse_psi_stream_line(r#"{"event":"assistant_text_delta","data":{"text":"hello "}}"#),
            Some(ParsedPsiEvent::AssistantTextDelta("hello ".to_string()))
        );
        assert_eq!(
            parse_psi_stream_line(r#"{"event":"thinking_delta","data":{"text":"hmm"}}"#),
            Some(ParsedPsiEvent::ThinkingDelta("hmm".to_string()))
        );
        assert_eq!(
            parse_psi_stream_line(
                r#"{"event":"tool_call_delta","data":{"id":"tc-1","text":"{\"cmd\":"}}"#
            ),
            Some(ParsedPsiEvent::ToolCallDelta {
                id: "tc-1".to_string(),
                text: "{\"cmd\":".to_string(),
            })
        );
        let tc = parse_psi_stream_line(
            r#"{"event":"tool_call","data":{"id":"tc-1","tool":"bash","input":{"command":"date"}}}"#,
        )
        .expect("tool_call");
        assert!(matches!(tc, ParsedPsiEvent::ToolCall { ref tool, .. } if tool == "bash"));

        let tr = parse_psi_stream_line(
            r#"{"event":"tool_result","data":{"id":"tc-1","tool":"bash","result":{"output":"Mon Dec 7","exitCode":0}}}"#,
        )
        .expect("tool_result");
        assert!(matches!(tr, ParsedPsiEvent::ToolResult { ref tool, .. } if tool == "bash"));
    }

    #[test]
    fn formats_tool_call_and_result_summaries() {
        let (summary, artifact) =
            format_tool_call_summary_and_artifact("bash", &json!({"command": "echo hi\ndate"}));
        assert!(summary.starts_with("bash: echo hi date"));
        assert_eq!(artifact, "$ echo hi\ndate");

        let (res_summary, res_text, is_err) = format_tool_result_summary_and_artifact(
            "bash",
            &json!({"output": "line1\nline2", "exitCode": 0}),
        );
        assert!(!is_err);
        assert!(res_summary.contains("bash (ok): line1 line2"));
        assert_eq!(res_text, "line1\nline2");

        let (err_summary, _, is_err2) = format_tool_result_summary_and_artifact(
            "bash",
            &json!({"output": "boom", "exitCode": 1}),
        );
        assert!(is_err2);
        assert!(err_summary.contains("bash (error): boom"));
    }
}
