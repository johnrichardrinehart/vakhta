use std::collections::BTreeMap;

use serde_json::{Value, json};
use vakhta_client::{LlmModelSpec, PublicLlmRoute, VakhtaClient};

use crate::tools::{
    anthropic_tools_json, gemini_tools_json, openai_chat_tools_json, openai_responses_tools_json,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveModel {
    pub route: String,
    pub protocol: String,
    pub model_id: String,
    pub context_window: Option<u32>,
    pub max_tokens: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Value,
}

#[derive(Debug, Clone)]
pub enum ChatMessage {
    User(String),
    Assistant {
        text: String,
        tool_calls: Vec<ToolCall>,
    },
    ToolResult {
        call_id: String,
        tool_name: String,
        content: String,
        is_error: bool,
    },
}

#[derive(Debug, Clone, Default)]
pub struct TurnResponse {
    pub text: String,
    pub tool_calls: Vec<ToolCall>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
}

/// Resolves the active model from brokered `vakhtad` routes and an optional user selector.
#[must_use]
pub fn select_model(routes: &[PublicLlmRoute], requested: Option<&str>) -> Option<ActiveModel> {
    let mut candidates: Vec<(&PublicLlmRoute, &LlmModelSpec)> = Vec::new();
    for route in routes {
        for model in &route.models {
            candidates.push((route, model));
        }
    }

    if let Some(raw_req) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        // 1. Exact `route/model` match
        if let Some((req_route, req_model)) = raw_req.split_once('/') {
            if let Some((r, m)) = candidates.iter().find(|(r, m)| {
                r.name.eq_ignore_ascii_case(req_route) && m.id.eq_ignore_ascii_case(req_model)
            }) {
                return Some(active_from_spec(r, m));
            }
            // Route matches even if model list is empty or model is custom
            if let Some(r) = routes
                .iter()
                .find(|r| r.name.eq_ignore_ascii_case(req_route))
            {
                return Some(ActiveModel {
                    route: r.name.clone(),
                    protocol: r.protocol.clone(),
                    model_id: req_model.to_string(),
                    context_window: None,
                    max_tokens: None,
                });
            }
        }
        // 2. Exact model ID match
        if let Some((r, m)) = candidates
            .iter()
            .find(|(_, m)| m.id.eq_ignore_ascii_case(raw_req))
        {
            return Some(active_from_spec(r, m));
        }
        // 3. Case-insensitive substring match
        let lower = raw_req.to_ascii_lowercase();
        if let Some((r, m)) = candidates.iter().find(|(r, m)| {
            m.id.to_ascii_lowercase().contains(&lower)
                || format!("{}/{}", r.name, m.id)
                    .to_ascii_lowercase()
                    .contains(&lower)
        }) {
            return Some(active_from_spec(r, m));
        }
    }

    // Default selection: prefer a model from an anthropic/openai-codex/openai/gemini route.
    for preferred_proto in ["anthropic", "openai-codex", "openai", "gemini"] {
        if let Some((r, m)) = candidates
            .iter()
            .find(|(r, _)| r.protocol.eq_ignore_ascii_case(preferred_proto))
        {
            return Some(active_from_spec(r, m));
        }
    }
    if let Some((r, m)) = candidates.first() {
        return Some(active_from_spec(r, m));
    }
    // Fallback if a route exists without explicit models metadata.
    routes.first().map(|r| ActiveModel {
        route: r.name.clone(),
        protocol: r.protocol.clone(),
        model_id: "default".to_string(),
        context_window: None,
        max_tokens: None,
    })
}

fn active_from_spec(route: &PublicLlmRoute, spec: &LlmModelSpec) -> ActiveModel {
    ActiveModel {
        route: route.name.clone(),
        protocol: route.protocol.clone(),
        model_id: spec.id.clone(),
        context_window: spec.context_window,
        max_tokens: spec.max_tokens,
    }
}

/// Rough token estimate for status bar context percentage (4 chars ≈ 1 token).
#[must_use]
pub fn estimate_context_tokens(messages: &[ChatMessage]) -> u64 {
    let chars: usize = messages
        .iter()
        .map(|msg| match msg {
            ChatMessage::User(t) => t.len() + 16,
            ChatMessage::Assistant { text, tool_calls } => {
                text.len()
                    + tool_calls
                        .iter()
                        .map(|tc| tc.name.len() + tc.arguments.to_string().len() + 24)
                        .sum::<usize>()
                    + 16
            }
            ChatMessage::ToolResult { content, .. } => content.len() + 24,
        })
        .sum();
    ((chars / 4) as u64).max(1)
}

const SYSTEM_PROMPT: &str = "You are omp, an interactive coding agent running inside a local vakhta Linux environment with bash, python3, and filesystem tools. Be concise, accurate, and verify changes with tools when appropriate.";

/// Streams a single assistant turn via `vakhtad`'s brokered `/v1/llm/{route}/...` gateway.
pub async fn stream_turn<F>(
    client: &VakhtaClient,
    auth_headers: &[(&'static str, String)],
    session_id: Option<&str>,
    model: &ActiveModel,
    messages: &[ChatMessage],
    on_text_delta: F,
) -> Result<TurnResponse, String>
where
    F: FnMut(&str),
{
    match model.protocol.to_ascii_lowercase().as_str() {
        "anthropic" => {
            stream_anthropic(
                client,
                auth_headers,
                session_id,
                model,
                messages,
                on_text_delta,
            )
            .await
        }
        "openai-codex" => {
            stream_openai_responses(
                client,
                auth_headers,
                session_id,
                model,
                messages,
                on_text_delta,
            )
            .await
        }
        "gemini" => {
            stream_gemini(
                client,
                auth_headers,
                session_id,
                model,
                messages,
                on_text_delta,
            )
            .await
        }
        _ => {
            stream_openai_chat(
                client,
                auth_headers,
                session_id,
                model,
                messages,
                on_text_delta,
            )
            .await
        }
    }
}

fn build_post_request(
    client: &VakhtaClient,
    auth_headers: &[(&'static str, String)],
    session_id: Option<&str>,
    path: &str,
    body: &Value,
) -> reqwest::RequestBuilder {
    let mut req = client
        .http()
        .post(client.url(path))
        .header("content-type", "application/json")
        .header("accept", "text/event-stream");
    for (name, value) in auth_headers {
        req = req.header(*name, value.as_str());
    }
    if let Some(sid) = session_id.filter(|s| !s.is_empty()) {
        req = req.header("x-vakhta-session-id", sid);
    }
    req.json(body)
}

async fn consume_sse_stream<H>(mut resp: reqwest::Response, mut on_event: H) -> Result<(), String>
where
    H: FnMut(Option<&str>, &str),
{
    let mut buffer = Vec::<u8>::new();
    let mut current_event: Option<String> = None;
    let mut data_lines: Vec<String> = Vec::new();

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| format!("stream read failed: {err}"))?
    {
        buffer.extend_from_slice(&chunk);
        while let Some(nl) = buffer.iter().position(|&b| b == b'\n') {
            let mut line_bytes = buffer.drain(..=nl).collect::<Vec<u8>>();
            if line_bytes.ends_with(b"\n") {
                line_bytes.pop();
            }
            if line_bytes.ends_with(b"\r") {
                line_bytes.pop();
            }
            let line = String::from_utf8_lossy(&line_bytes);
            if line.is_empty() {
                if !data_lines.is_empty() {
                    let payload = data_lines.join("\n");
                    on_event(current_event.as_deref(), &payload);
                    data_lines.clear();
                }
                current_event = None;
            } else if let Some(rest) = line.strip_prefix("event:") {
                current_event = Some(rest.trim().to_string());
            } else if let Some(rest) = line.strip_prefix("data:") {
                data_lines.push(rest.trim_start().to_string());
            }
        }
    }

    if !buffer.is_empty() {
        let tail = String::from_utf8_lossy(&buffer);
        if let Some(rest) = tail.trim().strip_prefix("data:") {
            data_lines.push(rest.trim_start().to_string());
        }
    }
    if !data_lines.is_empty() {
        let payload = data_lines.join("\n");
        on_event(current_event.as_deref(), &payload);
    }
    Ok(())
}

async fn stream_anthropic<F>(
    client: &VakhtaClient,
    auth_headers: &[(&'static str, String)],
    session_id: Option<&str>,
    model: &ActiveModel,
    messages: &[ChatMessage],
    mut on_text_delta: F,
) -> Result<TurnResponse, String>
where
    F: FnMut(&str),
{
    let mut api_messages: Vec<Value> = Vec::new();
    for msg in messages {
        match msg {
            ChatMessage::User(text) => {
                api_messages.push(json!({ "role": "user", "content": text }));
            }
            ChatMessage::Assistant { text, tool_calls } => {
                let mut blocks: Vec<Value> = Vec::new();
                if !text.is_empty() {
                    blocks.push(json!({ "type": "text", "text": text }));
                }
                for tc in tool_calls {
                    blocks.push(json!({
                        "type": "tool_use",
                        "id": tc.id,
                        "name": tc.name,
                        "input": tc.arguments,
                    }));
                }
                if !blocks.is_empty() {
                    api_messages.push(json!({ "role": "assistant", "content": blocks }));
                }
            }
            ChatMessage::ToolResult {
                call_id,
                content,
                is_error,
                ..
            } => {
                let block = json!({
                    "type": "tool_result",
                    "tool_use_id": call_id,
                    "content": content,
                    "is_error": is_error,
                });
                // Group consecutive tool_result blocks into a single user message.
                let merged = if let Some(last) = api_messages.last_mut() {
                    if last.get("role").and_then(Value::as_str) == Some("user") {
                        if let Some(arr) = last.get_mut("content").and_then(Value::as_array_mut) {
                            arr.push(block.clone());
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !merged {
                    api_messages.push(json!({ "role": "user", "content": [block] }));
                }
            }
        }
    }

    let payload = json!({
        "model": model.model_id,
        "max_tokens": model.max_tokens.unwrap_or(4096),
        "system": SYSTEM_PROMPT,
        "messages": api_messages,
        "tools": anthropic_tools_json(),
        "stream": true,
    });

    let path = format!("/v1/llm/{}/v1/messages", model.route);
    let resp = build_post_request(client, auth_headers, session_id, &path, &payload)
        .header("anthropic-version", "2023-06-01")
        .send()
        .await
        .map_err(|err| format!("LLM request failed: {err}"))?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("LLM gateway returned HTTP {status}: {body}"));
    }

    let mut acc = AnthropicStreamAccumulator::default();
    consume_sse_stream(resp, |event_name, data| {
        acc.apply_event(event_name, data, &mut on_text_delta);
    })
    .await?;
    Ok(acc.finish())
}

#[derive(Default)]
struct AnthropicStreamAccumulator {
    text: String,
    active_tools: BTreeMap<usize, (String, String, String)>,
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
}

impl AnthropicStreamAccumulator {
    fn apply_event<F>(&mut self, event_name: Option<&str>, data: &str, on_delta: &mut F)
    where
        F: FnMut(&str),
    {
        let Ok(val) = serde_json::from_str::<Value>(data) else {
            return;
        };
        let kind = event_name.or_else(|| val.get("type").and_then(Value::as_str));
        match kind {
            Some("message_start") => {
                if let Some(in_tok) = val
                    .pointer("/message/usage/input_tokens")
                    .and_then(Value::as_u64)
                {
                    self.input_tokens = Some(in_tok);
                }
            }
            Some("content_block_start") => {
                let idx = val.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                if let Some(cb) = val.get("content_block") {
                    if cb.get("type").and_then(Value::as_str) == Some("tool_use") {
                        let id = cb
                            .get("id")
                            .and_then(Value::as_str)
                            .unwrap_or("call_0")
                            .to_string();
                        let name = cb
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        self.active_tools.insert(idx, (id, name, String::new()));
                    }
                }
            }
            Some("content_block_delta") => {
                let idx = val.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                if let Some(delta) = val.get("delta") {
                    match delta.get("type").and_then(Value::as_str) {
                        Some("text_delta") => {
                            if let Some(t) = delta.get("text").and_then(Value::as_str) {
                                self.text.push_str(t);
                                on_delta(t);
                            }
                        }
                        Some("input_json_delta") => {
                            if let Some(part) = delta.get("partial_json").and_then(Value::as_str) {
                                if let Some(entry) = self.active_tools.get_mut(&idx) {
                                    entry.2.push_str(part);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            Some("message_delta") => {
                if let Some(out_tok) = val.pointer("/usage/output_tokens").and_then(Value::as_u64) {
                    self.output_tokens = Some(out_tok);
                }
            }
            _ => {}
        }
    }

    fn finish(self) -> TurnResponse {
        let tool_calls = self
            .active_tools
            .into_values()
            .map(|(id, name, raw_json)| {
                let arguments = if raw_json.trim().is_empty() {
                    json!({})
                } else {
                    serde_json::from_str(&raw_json).unwrap_or_else(|_| json!({}))
                };
                ToolCall {
                    id,
                    name,
                    arguments,
                }
            })
            .collect();
        TurnResponse {
            text: self.text,
            tool_calls,
            input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
        }
    }
}

async fn stream_openai_chat<F>(
    client: &VakhtaClient,
    auth_headers: &[(&'static str, String)],
    session_id: Option<&str>,
    model: &ActiveModel,
    messages: &[ChatMessage],
    mut on_text_delta: F,
) -> Result<TurnResponse, String>
where
    F: FnMut(&str),
{
    let mut api_messages: Vec<Value> = vec![json!({
        "role": "system",
        "content": SYSTEM_PROMPT,
    })];
    for msg in messages {
        match msg {
            ChatMessage::User(text) => {
                api_messages.push(json!({ "role": "user", "content": text }));
            }
            ChatMessage::Assistant { text, tool_calls } => {
                let mut obj = json!({ "role": "assistant" });
                if !text.is_empty() {
                    obj["content"] = Value::String(text.clone());
                }
                if !tool_calls.is_empty() {
                    obj["tool_calls"] = Value::Array(
                        tool_calls
                            .iter()
                            .map(|tc| {
                                json!({
                                    "id": tc.id,
                                    "type": "function",
                                    "function": {
                                        "name": tc.name,
                                        "arguments": tc.arguments.to_string(),
                                    }
                                })
                            })
                            .collect(),
                    );
                }
                api_messages.push(obj);
            }
            ChatMessage::ToolResult {
                call_id, content, ..
            } => {
                api_messages.push(json!({
                    "role": "tool",
                    "tool_call_id": call_id,
                    "content": content,
                }));
            }
        }
    }

    let payload = json!({
        "model": model.model_id,
        "messages": api_messages,
        "tools": openai_chat_tools_json(),
        "stream": true,
    });

    let path = format!("/v1/llm/{}/chat/completions", model.route);
    let resp = build_post_request(client, auth_headers, session_id, &path, &payload)
        .send()
        .await
        .map_err(|err| format!("LLM request failed: {err}"))?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("LLM gateway returned HTTP {status}: {body}"));
    }

    let mut acc = OpenAiChatAccumulator::default();
    consume_sse_stream(resp, |_event, data| {
        acc.apply_data(data, &mut on_text_delta);
    })
    .await?;
    Ok(acc.finish())
}

#[derive(Default)]
struct OpenAiChatAccumulator {
    text: String,
    tool_calls: BTreeMap<usize, (String, String, String)>,
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
}

impl OpenAiChatAccumulator {
    fn apply_data<F>(&mut self, data: &str, on_delta: &mut F)
    where
        F: FnMut(&str),
    {
        if data.trim() == "[DONE]" {
            return;
        }
        let Ok(val) = serde_json::from_str::<Value>(data) else {
            return;
        };
        if let Some(p) = val.pointer("/usage/prompt_tokens").and_then(Value::as_u64) {
            self.input_tokens = Some(p);
        }
        if let Some(c) = val
            .pointer("/usage/completion_tokens")
            .and_then(Value::as_u64)
        {
            self.output_tokens = Some(c);
        }
        if let Some(delta) = val.pointer("/choices/0/delta") {
            if let Some(content) = delta.get("content").and_then(Value::as_str) {
                self.text.push_str(content);
                on_delta(content);
            }
            if let Some(calls) = delta.get("tool_calls").and_then(Value::as_array) {
                for call in calls {
                    let idx = call.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                    let entry = self
                        .tool_calls
                        .entry(idx)
                        .or_insert_with(|| (format!("call_{idx}"), String::new(), String::new()));
                    if let Some(id) = call.get("id").and_then(Value::as_str) {
                        entry.0 = id.to_string();
                    }
                    if let Some(name) = call.pointer("/function/name").and_then(Value::as_str) {
                        entry.1.push_str(name);
                    }
                    if let Some(args) = call.pointer("/function/arguments").and_then(Value::as_str)
                    {
                        entry.2.push_str(args);
                    }
                }
            }
        }
    }

    fn finish(self) -> TurnResponse {
        let tool_calls = self
            .tool_calls
            .into_values()
            .filter(|(_, name, _)| !name.is_empty())
            .map(|(id, name, raw)| {
                let arguments = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
                ToolCall {
                    id,
                    name,
                    arguments,
                }
            })
            .collect();
        TurnResponse {
            text: self.text,
            tool_calls,
            input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
        }
    }
}

async fn stream_openai_responses<F>(
    client: &VakhtaClient,
    auth_headers: &[(&'static str, String)],
    session_id: Option<&str>,
    model: &ActiveModel,
    messages: &[ChatMessage],
    mut on_text_delta: F,
) -> Result<TurnResponse, String>
where
    F: FnMut(&str),
{
    let mut input_items: Vec<Value> = Vec::new();
    for msg in messages {
        match msg {
            ChatMessage::User(text) => {
                input_items.push(json!({
                    "role": "user",
                    "content": [{ "type": "input_text", "text": text }],
                }));
            }
            ChatMessage::Assistant { text, tool_calls } => {
                if !text.is_empty() {
                    input_items.push(json!({
                        "role": "assistant",
                        "content": [{ "type": "output_text", "text": text }],
                    }));
                }
                for tc in tool_calls {
                    input_items.push(json!({
                        "type": "function_call",
                        "call_id": tc.id,
                        "name": tc.name,
                        "arguments": tc.arguments.to_string(),
                    }));
                }
            }
            ChatMessage::ToolResult {
                call_id, content, ..
            } => {
                input_items.push(json!({
                    "type": "function_call_output",
                    "call_id": call_id,
                    "output": content,
                }));
            }
        }
    }

    let payload = json!({
        "model": model.model_id,
        "instructions": SYSTEM_PROMPT,
        "input": input_items,
        "tools": openai_responses_tools_json(),
        "stream": true,
        "store": false,
    });

    let path = format!("/v1/llm/{}/codex/responses", model.route);
    let resp = build_post_request(client, auth_headers, session_id, &path, &payload)
        .send()
        .await
        .map_err(|err| format!("LLM request failed: {err}"))?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("LLM gateway returned HTTP {status}: {body}"));
    }

    let mut out = TurnResponse::default();
    consume_sse_stream(resp, |event_name, data| {
        if data.trim() == "[DONE]" {
            return;
        }
        let Ok(val) = serde_json::from_str::<Value>(data) else {
            return;
        };
        let kind = event_name.or_else(|| val.get("type").and_then(Value::as_str));
        match kind {
            Some("response.output_text.delta") => {
                if let Some(delta) = val.get("delta").and_then(Value::as_str) {
                    out.text.push_str(delta);
                    on_text_delta(delta);
                }
            }
            Some("response.output_item.done") => {
                if let Some(item) = val.get("item") {
                    if item.get("type").and_then(Value::as_str) == Some("function_call") {
                        let id = item
                            .get("call_id")
                            .or_else(|| item.get("id"))
                            .and_then(Value::as_str)
                            .unwrap_or("call_0")
                            .to_string();
                        let name = item
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let raw_args = item
                            .get("arguments")
                            .and_then(Value::as_str)
                            .unwrap_or("{}");
                        let arguments =
                            serde_json::from_str(raw_args).unwrap_or_else(|_| json!({}));
                        if !name.is_empty() {
                            out.tool_calls.push(ToolCall {
                                id,
                                name,
                                arguments,
                            });
                        }
                    }
                }
            }
            Some("response.completed") => {
                if let Some(in_tok) = val
                    .pointer("/response/usage/input_tokens")
                    .and_then(Value::as_u64)
                {
                    out.input_tokens = Some(in_tok);
                }
                if let Some(out_tok) = val
                    .pointer("/response/usage/output_tokens")
                    .and_then(Value::as_u64)
                {
                    out.output_tokens = Some(out_tok);
                }
            }
            _ => {}
        }
    })
    .await?;

    Ok(out)
}

async fn stream_gemini<F>(
    client: &VakhtaClient,
    auth_headers: &[(&'static str, String)],
    session_id: Option<&str>,
    model: &ActiveModel,
    messages: &[ChatMessage],
    mut on_text_delta: F,
) -> Result<TurnResponse, String>
where
    F: FnMut(&str),
{
    let mut contents: Vec<Value> = Vec::new();
    for msg in messages {
        match msg {
            ChatMessage::User(text) => {
                contents.push(json!({ "role": "user", "parts": [{ "text": text }] }));
            }
            ChatMessage::Assistant { text, tool_calls } => {
                let mut parts: Vec<Value> = Vec::new();
                if !text.is_empty() {
                    parts.push(json!({ "text": text }));
                }
                for tc in tool_calls {
                    parts.push(json!({
                        "functionCall": {
                            "name": tc.name,
                            "args": tc.arguments,
                        }
                    }));
                }
                if !parts.is_empty() {
                    contents.push(json!({ "role": "model", "parts": parts }));
                }
            }
            ChatMessage::ToolResult {
                tool_name, content, ..
            } => {
                contents.push(json!({
                    "role": "user",
                    "parts": [{
                        "functionResponse": {
                            "name": tool_name,
                            "response": { "result": content },
                        }
                    }]
                }));
            }
        }
    }

    let payload = json!({
        "systemInstruction": { "parts": [{ "text": SYSTEM_PROMPT }] },
        "contents": contents,
        "tools": gemini_tools_json(),
    });

    let path = format!(
        "/v1/llm/{}/models/{}:streamGenerateContent?alt=sse",
        model.route, model.model_id
    );
    let resp = build_post_request(client, auth_headers, session_id, &path, &payload)
        .send()
        .await
        .map_err(|err| format!("LLM request failed: {err}"))?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("LLM gateway returned HTTP {status}: {body}"));
    }

    let mut out = TurnResponse::default();
    let mut call_seq: usize = 0;
    consume_sse_stream(resp, |_event, data| {
        let Ok(val) = serde_json::from_str::<Value>(data) else {
            return;
        };
        if let Some(parts) = val
            .pointer("/candidates/0/content/parts")
            .and_then(Value::as_array)
        {
            for part in parts {
                if let Some(text) = part.get("text").and_then(Value::as_str) {
                    out.text.push_str(text);
                    on_text_delta(text);
                }
                if let Some(fc) = part.get("functionCall") {
                    if let Some(name) = fc.get("name").and_then(Value::as_str) {
                        call_seq += 1;
                        out.tool_calls.push(ToolCall {
                            id: format!("gemini_call_{call_seq}"),
                            name: name.to_string(),
                            arguments: fc.get("args").cloned().unwrap_or_else(|| json!({})),
                        });
                    }
                }
            }
        }
        if let Some(in_tok) = val
            .pointer("/usageMetadata/promptTokenCount")
            .and_then(Value::as_u64)
        {
            out.input_tokens = Some(in_tok);
        }
        if let Some(out_tok) = val
            .pointer("/usageMetadata/candidatesTokenCount")
            .and_then(Value::as_u64)
        {
            out.output_tokens = Some(out_tok);
        }
    })
    .await?;

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_routes() -> Vec<PublicLlmRoute> {
        vec![
            PublicLlmRoute {
                name: "openai".to_string(),
                protocol: "openai".to_string(),
                base_url_env: "PSI_OPENAI_BASE_URL".to_string(),
                api_key_env: Some("OPENAI_API_KEY".to_string()),
                model_env: None,
                models: vec![LlmModelSpec {
                    id: "gpt-5.4".to_string(),
                    tier: "deep".to_string(),
                    default_thinking: None,
                    max_tokens: Some(16_384),
                    context_window: Some(256_000),
                    input_cost_per_mtok_usd: None,
                    output_cost_per_mtok_usd: None,
                    cache_read_cost_per_mtok_usd: None,
                    budget_usd: None,
                    max_requests: None,
                }],
                budget_usd: None,
                max_requests: None,
                window_secs: None,
            },
            PublicLlmRoute {
                name: "claude-pro-max".to_string(),
                protocol: "anthropic".to_string(),
                base_url_env: "PSI_ANTHROPIC_CLAUDE_BASE_URL".to_string(),
                api_key_env: Some("ANTHROPIC_API_KEY".to_string()),
                model_env: None,
                models: vec![LlmModelSpec {
                    id: "claude-opus-4-6".to_string(),
                    tier: "deep".to_string(),
                    default_thinking: Some("high".to_string()),
                    max_tokens: Some(16_384),
                    context_window: Some(200_000),
                    input_cost_per_mtok_usd: None,
                    output_cost_per_mtok_usd: None,
                    cache_read_cost_per_mtok_usd: None,
                    budget_usd: None,
                    max_requests: None,
                }],
                budget_usd: None,
                max_requests: None,
                window_secs: None,
            },
        ]
    }

    #[test]
    fn select_model_prefers_anthropic_by_default_and_honors_explicit_selector() {
        let routes = sample_routes();
        let default_pick = select_model(&routes, None).expect("default model");
        assert_eq!(default_pick.model_id, "claude-opus-4-6");
        assert_eq!(default_pick.context_window, Some(200_000));

        let explicit = select_model(&routes, Some("openai/gpt-5.4")).expect("explicit");
        assert_eq!(explicit.route, "openai");
        assert_eq!(explicit.model_id, "gpt-5.4");
    }

    #[test]
    fn anthropic_stream_accumulates_text_and_tool_use() {
        let mut acc = AnthropicStreamAccumulator::default();
        let mut streamed = String::new();
        acc.apply_event(
            Some("content_block_delta"),
            r#"{"index":0,"delta":{"type":"text_delta","text":"Checking..."}}"#,
            &mut |s| streamed.push_str(s),
        );
        acc.apply_event(
            Some("content_block_start"),
            r#"{"index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"bash"}}"#,
            &mut |s| streamed.push_str(s),
        );
        acc.apply_event(
            Some("content_block_delta"),
            r#"{"index":1,"delta":{"type":"input_json_delta","partial_json":"{\"command\":\"id\"}"}}"#,
            &mut |s| streamed.push_str(s),
        );
        let res = acc.finish();
        assert_eq!(streamed, "Checking...");
        assert_eq!(res.text, "Checking...");
        assert_eq!(res.tool_calls.len(), 1);
        assert_eq!(res.tool_calls[0].name, "bash");
        assert_eq!(res.tool_calls[0].arguments["command"], "id");
    }

    #[test]
    fn openai_chat_stream_accumulates_text_and_tool_calls() {
        let mut acc = OpenAiChatAccumulator::default();
        let mut streamed = String::new();
        acc.apply_data(r#"{"choices":[{"delta":{"content":"Hi "}}]}"#, &mut |s| {
            streamed.push_str(s)
        });
        acc.apply_data(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"read","arguments":"{\"path\":"}}]}}]}"#,
            &mut |s| streamed.push_str(s),
        );
        acc.apply_data(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"/etc/hosts\"}"}}]}}]}"#,
            &mut |s| streamed.push_str(s),
        );
        acc.apply_data("[DONE]", &mut |s| streamed.push_str(s));
        let res = acc.finish();
        assert_eq!(streamed, "Hi ");
        assert_eq!(res.tool_calls.len(), 1);
        assert_eq!(res.tool_calls[0].name, "read");
        assert_eq!(res.tool_calls[0].arguments["path"], "/etc/hosts");
    }
}
