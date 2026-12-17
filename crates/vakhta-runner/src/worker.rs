use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::fs;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

use crate::repo_shim::{RunnerToolShim, dispatch_session_question};
use crate::stream::{ParsedPsiEvent, TurnStreamPublisher};
use vakhta_client::{LlmLoopbackShim, ModelRecommendation, VakhtaClient};

/// Sentinel prefix separating structured harness events from arbitrary stdout prints.
pub const HARNESS_EVENT_PREFIX: &str = "\x1eVAKHTA:";

/// Embedded Lua persistent harness executed inside a long-lived `psi` process
/// (one process per active session, kept resident across turns until idle eviction).
pub const PSI_PERSISTENT_HARNESS_LUA: &str = r#"
local PREFIX = "\x1eVAKHTA:"

local function emit(tbl)
  local ok, encoded = pcall(psi.json_encode, tbl)
  if ok and encoded then
    io.stdout:write(PREFIX .. encoded .. "\n")
    io.stdout:flush()
  end
end

local function decode_maybe_json(val)
  if type(val) == "string" then
    local ok, parsed = pcall(psi.json_decode, val)
    if ok and parsed ~= nil then
      return parsed
    end
    return val
  end
  return val
end

local function saved_model_from_jsonl(path)
  local fh = io.open(path, "r")
  if not fh then
    return nil
  end
  local last_model = nil
  for line in fh:lines() do
    if line:find('"model_change"', 1, true) then
      local ok, entry = pcall(psi.json_decode, line)
      if ok and type(entry) == "table" and entry.type == "model_change" then
        local model_id = entry.modelId or entry.model
        if type(model_id) == "string" and model_id ~= "" then
          if type(entry.provider) == "string" and entry.provider ~= "" and not model_id:find("/", 1, true) then
            last_model = entry.provider .. "/" .. model_id
          else
            last_model = model_id
          end
        end
      end
    end
  end
  fh:close()
  return last_model
end

local session_file = os.getenv("VAKHTA_SESSION_FILE") or ""
-- Ensure session.save() writes the JSONL checkpoint to session_file after every turn.
psi.no_session = false
local env_model = os.getenv("VAKHTA_INITIAL_MODEL")
if env_model == "" then env_model = nil end
local env_thinking = os.getenv("VAKHTA_INITIAL_THINKING")
if env_thinking == "" then env_thinking = nil end
local env_max_tokens = tonumber(os.getenv("VAKHTA_INITIAL_MAX_TOKENS") or "")

local persisted_model = saved_model_from_jsonl(session_file)
local initial_model = persisted_model or env_model

local runtime = psi.agent_runtime.new({
  session_file = session_file,
  model = initial_model,
  thinking_level = env_thinking,
  max_tokens = env_max_tokens,
})

local boot_ok, boot_err = runtime:bootstrap()
if not boot_ok then
  emit({ event = "fatal", error = tostring(boot_err or "bootstrap failed") })
  os.exit(1)
end

-- If the session had a persisted model_change, reflect it as the runtime override
-- without appending a duplicate model_change entry.
if persisted_model and psi.agent and psi.agent.configure then
  psi.agent.configure({ model = persisted_model })
end

local current_request_id = ""
local asked_user_in_turn = false

local function register_vakhta_tools()
  if not (psi.tools and psi.tools.register and psi.records and psi.records.new_tool and psi.records.new_tool_result) then
    return
  end

  psi.tools.register(psi.records.new_tool(
    "ask_user",
    "Ask the human user a clarifying question and send an immediate push notification via Vakhta (ntfy). Use this whenever you need a decision, missing credential/input, or confirmation before continuing.",
    "Ask the user a question and alert them via Vakhta notification: input { question: string, options?: string[] }",
    {
      "Call ask_user when you are blocked on a user decision or missing requirement, then state your question concisely and stop to wait for the user's reply.",
    },
    {
      type = "object",
      properties = {
        question = {
          type = "string",
          description = "Clear, concise question for the human user.",
        },
        options = {
          type = "array",
          items = { type = "string" },
          description = "Optional list of concrete choices for the user.",
        },
      },
      required = { "question" },
    },
    function(input)
      local q = type(input) == "table" and tostring(input.question or "") or ""
      q = q:match("^%s*(.-)%s*$") or ""
      if q == "" then
        return psi.records.new_tool_result(false, "ask_user", "question must not be empty", {})
      end
      local opts = {}
      if type(input) == "table" and type(input.options) == "table" then
        for _, v in ipairs(input.options) do
          local s = tostring(v or ""):match("^%s*(.-)%s*$") or ""
          if s ~= "" then
            table.insert(opts, s)
          end
        end
      end
      asked_user_in_turn = true
      emit({
        event = "agent_question",
        request_id = current_request_id,
        data = {
          question = q,
          options = opts,
          source = "ask_user",
        },
      })
      return psi.records.new_tool_result(true, "ask_user", nil, {
        notified = true,
        question = q,
        options = opts,
        instruction = "Question notification dispatched to the user. Repeat the question briefly in your reply and end the turn to wait for their response.",
      })
    end
  ))

  local shim_url = os.getenv("VAKHTA_TOOL_SHIM_URL") or ""
  local shim_tok = os.getenv("VAKHTA_TOOL_SHIM_TOKEN") or ""
  local session_id = os.getenv("VAKHTA_SESSION_ID") or ""
  if shim_url ~= "" and shim_tok ~= "" then
    psi.tools.register(psi.records.new_tool(
      "resolve_repo",
      "Resolve and unpack a GitHub (github.com/owner/repo) or SourceHut (git.sr.ht/~user/repo) repository into the local session workspace using Vakhta's OpenBao-backed SSH broker.",
      "Resolve a GitHub or SourceHut repository into the workspace: input { repo: string, ref?: string, subpath?: string, dest?: string }",
      {
        "Use resolve_repo instead of raw git clone when fetching GitHub or SourceHut repositories on Vakhta runner hosts.",
      },
      {
        type = "object",
        properties = {
          repo = {
            type = "string",
            description = "Repository locator such as github.com/owner/repo or git.sr.ht/~user/repo",
          },
          ref = {
            type = "string",
            description = "Optional branch, tag, or 40-char commit SHA",
          },
          subpath = {
            type = "string",
            description = "Optional relative subdirectory or file within the repository",
          },
          dest = {
            type = "string",
            description = "Optional relative destination directory inside the session workspace",
          },
        },
        required = { "repo" },
      },
      function(input)
        if type(input) ~= "table" or type(input.repo) ~= "string" or input.repo:match("^%s*$") then
          return psi.records.new_tool_result(false, "resolve_repo", "repo is required", {})
        end
        local payload = {
          session_id = session_id,
          repo = input.repo,
        }
        if type(input.ref) == "string" and input.ref ~= "" then
          payload.ref = input.ref
        end
        if type(input.subpath) == "string" and input.subpath ~= "" then
          payload.subpath = input.subpath
        end
        if type(input.dest) == "string" and input.dest ~= "" then
          payload.dest = input.dest
        end
        local enc_ok, body_json = pcall(psi.json_encode, payload)
        if not enc_ok or not body_json then
          return psi.records.new_tool_result(false, "resolve_repo", "failed to encode request", {})
        end
        local req_file = os.tmpname()
        local hdr_file = os.tmpname()
        local rf = io.open(req_file, "wb")
        if not rf then
          pcall(os.remove, req_file)
          pcall(os.remove, hdr_file)
          return psi.records.new_tool_result(false, "resolve_repo", "failed to open temp request file", {})
        end
        rf:write(body_json)
        rf:close()
        local hf = io.open(hdr_file, "wb")
        if not hf then
          pcall(os.remove, req_file)
          pcall(os.remove, hdr_file)
          return psi.records.new_tool_result(false, "resolve_repo", "failed to open temp header file", {})
        end
        hf:write('header = "Authorization: Bearer ' .. shim_tok .. '"\n')
        hf:write('header = "Content-Type: application/json"\n')
        hf:close()

        local cmd = string.format(
          "curl -sS -K %q -X POST --data-binary @%q %q 2>&1",
          hdr_file,
          req_file,
          shim_url .. "/v1/tools/resolve-repo"
        )
        local p = io.popen(cmd, "r")
        local raw = p and p:read("*a") or ""
        if p then p:close() end
        pcall(os.remove, req_file)
        pcall(os.remove, hdr_file)

        local dec_ok, resp = pcall(psi.json_decode, raw)
        if not dec_ok or type(resp) ~= "table" then
          return psi.records.new_tool_result(false, "resolve_repo", "invalid shim response: " .. tostring(raw), {})
        end
        if resp.ok ~= true then
          return psi.records.new_tool_result(false, "resolve_repo", tostring(resp.error or "repo resolution failed"), resp)
        end
        return psi.records.new_tool_result(true, "resolve_repo", nil, resp)
      end
    ))
  end
end

pcall(register_vakhta_tools)

local function effective_model_str()
  if psi.agent and psi.agent.effective_model then
    local ok, m = pcall(psi.agent.effective_model, runtime.opts.model)
    if ok and type(m) == "string" and m ~= "" then
      return m
    end
  end
  return runtime.opts.model or initial_model or ""
end

emit({
  event = "ready",
  model = effective_model_str(),
})

for line in io.stdin:lines() do
  local trimmed = line:match("^%s*(.-)%s*$")
  if trimmed ~= "" then
    local ok, req = pcall(psi.json_decode, trimmed)
    if not ok or type(req) ~= "table" then
      emit({ event = "protocol_error", error = "invalid JSON command" })
    elseif req.op == "shutdown" then
      pcall(function() runtime:save() end)
      pcall(function() runtime:close() end)
      emit({ event = "bye" })
      break
    elseif req.op == "set_model" then
      local new_model = tostring(req.model or "")
      if new_model ~= "" and psi.agent and psi.agent.set_model then
        psi.agent.set_model(new_model)
      end
      emit({
        event = "model_updated",
        request_id = req.request_id or "",
        model = effective_model_str(),
      })
    elseif req.op == "turn" then
      local req_id = tostring(req.request_id or "")
      local prompt = tostring(req.prompt or "")
      current_request_id = req_id
      asked_user_in_turn = false

      -- Handle direct `/model <name>` and `/thinking <level>` steering commands cleanly in-process.
      local slash_model = prompt:match("^/model%s+(%S+)$")
      local slash_thinking = prompt:match("^/thinking%s+(%S+)$")
      if slash_model and psi.agent and psi.agent.set_model then
        psi.agent.set_model(slash_model)
        pcall(function() runtime:save() end)
        local reply = "Model switched to " .. effective_model_str() .. " (persisted in session)."
        emit({ event = "assistant_text_delta", request_id = req_id, data = { text = reply } })
        emit({
          event = "turn_complete",
          request_id = req_id,
          ok = true,
          reply = reply,
          model = effective_model_str(),
        })
      elseif slash_thinking and psi.agent and psi.agent.set_reasoning_effort then
        psi.agent.set_reasoning_effort(slash_thinking)
        runtime.opts.thinking_level = slash_thinking
        local reply = "Thinking level set to " .. slash_thinking .. "."
        emit({ event = "assistant_text_delta", request_id = req_id, data = { text = reply } })
        emit({
          event = "turn_complete",
          request_id = req_id,
          ok = true,
          reply = reply,
          model = effective_model_str(),
        })
      else
        local observer = {
          on_thinking_delta = function(text)
            if type(text) == "string" and text ~= "" then
              emit({ event = "thinking_delta", request_id = req_id, data = { text = text } })
            end
          end,
          on_assistant_text_delta = function(text)
            if type(text) == "string" and text ~= "" then
              emit({ event = "assistant_text_delta", request_id = req_id, data = { text = text } })
            end
          end,
          on_tool_call_delta = function(id, partial_json)
            if type(partial_json) == "string" and partial_json ~= "" then
              emit({
                event = "tool_call_delta",
                request_id = req_id,
                data = {
                  id = id or "",
                  text = partial_json,
                },
              })
            end
          end,
          on_tool_call = function(id, name, input_json)
            emit({
              event = "tool_call",
              request_id = req_id,
              data = {
                id = id or "",
                tool = name or "tool",
                input = decode_maybe_json(input_json) or {},
              },
            })
          end,
          on_tool_result = function(id, name, result_json)
            emit({
              event = "tool_result",
              request_id = req_id,
              data = {
                id = id or "",
                tool = name or "tool",
                result = decode_maybe_json(result_json) or {},
              },
            })
          end,
        }

        local turn_ok, reply, _meta = runtime:turn(prompt, { observer = observer })
        emit({
          event = "turn_complete",
          request_id = req_id,
          ok = turn_ok == true,
          reply = tostring(reply or ""),
          model = effective_model_str(),
          asked_user = asked_user_in_turn,
        })
      end
    end
  end
end
"#;

/// Ensure the persistent `psi` Lua harness script exists under `session_dir/.vakhta-psi-ext/`.
pub async fn ensure_psi_harness_script(session_dir: &Path) -> std::io::Result<PathBuf> {
    let ext_dir = session_dir.join(".vakhta-psi-ext");
    fs::create_dir_all(&ext_dir).await?;
    let script_path = ext_dir.join("vakhta_harness.lua");
    let needs_write = match fs::read_to_string(&script_path).await {
        Ok(existing) => existing != PSI_PERSISTENT_HARNESS_LUA,
        Err(_) => true,
    };
    if needs_write {
        fs::write(&script_path, PSI_PERSISTENT_HARNESS_LUA).await?;
    }
    Ok(script_path)
}

#[derive(Debug, Clone, PartialEq)]
pub enum HarnessProtocolMessage {
    Ready {
        model: String,
    },
    PsiEvent(ParsedPsiEvent),
    AgentQuestion {
        request_id: String,
        question: String,
        options: Vec<String>,
        source: String,
    },
    TurnComplete {
        request_id: String,
        ok: bool,
        reply: String,
        model: String,
        asked_user: bool,
    },
    Fatal(String),
    Bye,
}

/// Parse one stdout line from the persistent `psi` harness process.
/// Lines without `HARNESS_EVENT_PREFIX` are ignored so arbitrary stdout output
/// inside tool/Lua evals cannot corrupt the control stream.
pub fn parse_harness_stdout_line(line: &str) -> Option<HarnessProtocolMessage> {
    let payload = line.strip_prefix(HARNESS_EVENT_PREFIX)?.trim();
    if payload.is_empty() {
        return None;
    }
    let val: Value = serde_json::from_str(payload).ok()?;
    let event = val.get("event").and_then(Value::as_str)?;
    match event {
        "ready" => Some(HarnessProtocolMessage::Ready {
            model: val
                .get("model")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        }),
        "agent_question" => {
            let data = val.get("data").unwrap_or(&Value::Null);
            let question = data
                .get("question")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if question.is_empty() {
                return None;
            }
            let options = data
                .get("options")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let source = data
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("ask_user")
                .to_string();
            Some(HarnessProtocolMessage::AgentQuestion {
                request_id: val
                    .get("request_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                question,
                options,
                source,
            })
        }
        "turn_complete" => Some(HarnessProtocolMessage::TurnComplete {
            request_id: val
                .get("request_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            ok: val.get("ok").and_then(Value::as_bool).unwrap_or(false),
            reply: val
                .get("reply")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            model: val
                .get("model")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            asked_user: val
                .get("asked_user")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }),
        "fatal" => Some(HarnessProtocolMessage::Fatal(
            val.get("error")
                .and_then(Value::as_str)
                .unwrap_or("harness fatal error")
                .to_string(),
        )),
        "bye" => Some(HarnessProtocolMessage::Bye),
        _ => crate::stream::parse_psi_stream_line(payload).map(HarnessProtocolMessage::PsiEvent),
    }
}

pub struct PersistentTurnOutcome {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub effective_model: Option<String>,
    pub worker_pid: Option<u32>,
    pub asked_user: bool,
}

/// Detect whether a completed assistant reply ends with a plain-text question for the user.
///
/// Strips fenced code blocks and ignores URL query strings so normal technical answers
/// containing code or links do not trigger false alerts.
pub fn extract_trailing_question(reply: &str) -> Option<String> {
    let mut cleaned = String::with_capacity(reply.len());
    let mut in_fence = false;
    for line in reply.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence {
            cleaned.push_str(line);
            cleaned.push('\n');
        }
    }

    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }

    let last_para = trimmed
        .rsplit("\n\n")
        .map(str::trim)
        .find(|p| !p.is_empty())?;
    let last_line = last_para
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())?;

    let stripped_end = last_line.trim_end_matches(['*', '_', '"', '\'', ')', ']', '`']);
    if !stripped_end.ends_with('?') {
        return None;
    }

    // Reject bare URLs ending with `?` or query-like tokens with no space.
    let last_token = stripped_end.split_whitespace().last().unwrap_or("");
    if last_token.starts_with("http://") || last_token.starts_with("https://") {
        return None;
    }

    let summary: String = last_para
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let mut bounded: String = summary.chars().take(400).collect();
    if summary.chars().count() > 400 {
        bounded.push('…');
    }
    if bounded.trim().is_empty() {
        None
    } else {
        Some(bounded)
    }
}

pub struct PersistentPsiWorker {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    pid: Option<u32>,
    epoch: u64,
    last_used: Instant,
    effective_model: Option<String>,
}

impl PersistentPsiWorker {
    #[allow(clippy::too_many_arguments)]
    pub async fn spawn(
        agent_cmd: &str,
        session_dir: &Path,
        session_id: &str,
        epoch: u64,
        jsonl_path: &Path,
        initial_model: Option<&str>,
        initial_thinking: Option<&str>,
        initial_max_tokens: Option<u32>,
        llm_shim: Option<&LlmLoopbackShim>,
        tool_shim: Option<&RunnerToolShim>,
        recommended_model: Option<&ModelRecommendation>,
    ) -> Result<Self, String> {
        let harness_path = ensure_psi_harness_script(session_dir)
            .await
            .map_err(|e| format!("write persistent psi harness script: {e}"))?;

        let mut cmd = Command::new(agent_cmd);
        cmd.arg("--eval=dofile(os.getenv('VAKHTA_HARNESS_SCRIPT'))")
            .env("VAKHTA_HARNESS_SCRIPT", &harness_path)
            .env("VAKHTA_SESSION_FILE", jsonl_path)
            .env("PSI_MARKDOWN", "0")
            .env("PSI_SHOW_THINKING", "0")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());

        if let Some(m) = initial_model.filter(|s| !s.trim().is_empty()) {
            cmd.env("VAKHTA_INITIAL_MODEL", m);
        }
        if let Some(t) = initial_thinking.filter(|s| !s.trim().is_empty()) {
            cmd.env("VAKHTA_INITIAL_THINKING", t);
        }
        if let Some(mt) = initial_max_tokens {
            cmd.env("VAKHTA_INITIAL_MAX_TOKENS", mt.to_string());
        }
        if let Some(shim) = llm_shim {
            shim.apply_to_command(&mut cmd, session_id, recommended_model);
        }
        if let Some(tshim) = tool_shim {
            tshim.apply_to_command(&mut cmd, session_id);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn persistent psi worker '{agent_cmd}': {e}"))?;
        let pid = child.id();
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "persistent psi worker missing stdin".to_string())?;
        let stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| "persistent psi worker missing stdout".to_string())?;
        let mut stdout = BufReader::new(stdout_pipe);

        // Wait for the harness `ready` frame (bounded to 15s).
        let ready_model = tokio::time::timeout(Duration::from_secs(15), async {
            let mut line = String::new();
            loop {
                line.clear();
                let n = stdout
                    .read_line(&mut line)
                    .await
                    .map_err(|e| format!("read ready from persistent psi worker: {e}"))?;
                if n == 0 {
                    return Err("persistent psi worker exited before ready".to_string());
                }
                match parse_harness_stdout_line(&line) {
                    Some(HarnessProtocolMessage::Ready { model }) => return Ok(model),
                    Some(HarnessProtocolMessage::Fatal(err)) => return Err(err),
                    _ => continue,
                }
            }
        })
        .await
        .map_err(|_| "timed out waiting for persistent psi worker ready".to_string())??;

        let effective_model = if ready_model.trim().is_empty() {
            initial_model.map(ToString::to_string)
        } else {
            Some(ready_model)
        };

        eprintln!(
            "vakhta-runner: spawned persistent psi worker session={} pid={:?} model={:?}",
            session_id, pid, effective_model
        );

        Ok(Self {
            child,
            stdin,
            stdout,
            pid,
            epoch,
            last_used: Instant::now(),
            effective_model,
        })
    }

    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn is_idle_past(&self, ttl: Duration) -> bool {
        self.last_used.elapsed() >= ttl
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_turn(
        &mut self,
        client: &VakhtaClient,
        auth_headers: &[(&'static str, String)],
        session_id: &str,
        host_id: &str,
        request_id: &str,
        prompt: &str,
        publisher: &mut TurnStreamPublisher,
    ) -> Result<PersistentTurnOutcome, String> {
        self.last_used = Instant::now();
        let req_line = serde_json::to_string(&json!({
            "op": "turn",
            "request_id": request_id,
            "prompt": prompt,
        }))
        .map_err(|e| format!("encode turn command: {e}"))?;

        self.stdin
            .write_all(req_line.as_bytes())
            .await
            .map_err(|e| format!("write turn command to persistent psi worker: {e}"))?;
        self.stdin
            .write_all(b"\n")
            .await
            .map_err(|e| format!("write newline to persistent psi worker: {e}"))?;
        self.stdin
            .flush()
            .await
            .map_err(|e| format!("flush turn command to persistent psi worker: {e}"))?;

        let mut line = String::new();
        let mut flush_tick = tokio::time::interval(Duration::from_millis(50));
        let mut saw_agent_question = false;
        loop {
            line.clear();
            tokio::select! {
                _ = flush_tick.tick() => {
                    publisher.flush_if_due().await;
                }
                read_res = self.stdout.read_line(&mut line) => {
                    let n = read_res.map_err(|e| format!("read persistent psi stdout: {e}"))?;
                    if n == 0 {
                        return Err("persistent psi worker exited mid-turn".to_string());
                    }
                    match parse_harness_stdout_line(&line) {
                        Some(HarnessProtocolMessage::PsiEvent(ev)) => {
                            publisher.emit_psi_event(ev).await;
                        }
                        Some(HarnessProtocolMessage::AgentQuestion {
                            request_id: q_req_id,
                            question,
                            options,
                            source,
                        }) => {
                            saw_agent_question = true;
                            let effective_req = if q_req_id.trim().is_empty() {
                                Some(request_id)
                            } else {
                                Some(q_req_id.as_str())
                            };
                            if let Err(err) = dispatch_session_question(
                                client,
                                auth_headers,
                                session_id,
                                host_id,
                                effective_req,
                                &question,
                                &options,
                                &source,
                            )
                            .await
                            {
                                eprintln!(
                                    "vakhta-runner: failed to dispatch ask_user question for {session_id}: {err}"
                                );
                            }
                        }
                        Some(HarnessProtocolMessage::TurnComplete {
                            ok,
                            reply,
                            model,
                            asked_user,
                            ..
                        }) => {
                            self.last_used = Instant::now();
                            if !model.trim().is_empty() {
                                self.effective_model = Some(model.clone());
                            }
                            let (stdout, stderr, exit_code) = if ok {
                                (reply, String::new(), 0)
                            } else {
                                (String::new(), reply, 1)
                            };
                            return Ok(PersistentTurnOutcome {
                                stdout,
                                stderr,
                                exit_code,
                                effective_model: self.effective_model.clone(),
                                worker_pid: self.pid,
                                asked_user: asked_user || saw_agent_question,
                            });
                        }
                        Some(HarnessProtocolMessage::Fatal(err)) => {
                            return Err(err);
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    pub async fn shutdown(&mut self) {
        let _ = self.stdin.write_all(b"{\"op\":\"shutdown\"}\n").await;
        let _ = self.stdin.flush().await;
        let _ = tokio::time::timeout(Duration::from_secs(3), self.child.wait()).await;
        if self.is_alive() {
            let _ = self.child.kill().await;
            let _ = self.child.wait().await;
        }
    }
}

/// Manages one persistent `psi` worker process per active session with idle eviction.
#[derive(Clone)]
pub struct SessionWorkerPool {
    workers: Arc<Mutex<HashMap<String, Arc<Mutex<PersistentPsiWorker>>>>>,
    idle_ttl: Duration,
}

impl SessionWorkerPool {
    pub fn new(idle_ttl: Duration) -> Self {
        Self {
            workers: Arc::new(Mutex::new(HashMap::new())),
            idle_ttl,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn execute_turn(
        &self,
        client: &VakhtaClient,
        auth_headers: &[(&'static str, String)],
        host_id: &str,
        agent_cmd: &str,
        session_dir: &Path,
        session_id: &str,
        epoch: u64,
        jsonl_path: &Path,
        initial_model: Option<&str>,
        initial_thinking: Option<&str>,
        initial_max_tokens: Option<u32>,
        llm_shim: Option<&LlmLoopbackShim>,
        tool_shim: Option<&RunnerToolShim>,
        recommended_model: Option<&ModelRecommendation>,
        request_id: &str,
        prompt: &str,
        publisher: &mut TurnStreamPublisher,
    ) -> Result<PersistentTurnOutcome, String> {
        // Refresh loopback shim routes before each turn so newly added providers/models work immediately.
        if let Some(shim) = llm_shim {
            let _ = shim.refresh_routes().await;
        }

        let existing = {
            let map = self.workers.lock().await;
            map.get(session_id).cloned()
        };

        if let Some(worker_arc) = existing {
            let mut worker = worker_arc.lock().await;
            if worker.epoch != epoch {
                eprintln!(
                    "vakhta-runner: evicting persistent worker for {} due to epoch change ({} -> {})",
                    session_id, worker.epoch, epoch
                );
                worker.shutdown().await;
                drop(worker);
                self.evict_entry(session_id, &worker_arc).await;
            } else if worker.is_alive() {
                match worker
                    .run_turn(
                        client,
                        auth_headers,
                        session_id,
                        host_id,
                        request_id,
                        prompt,
                        publisher,
                    )
                    .await
                {
                    Ok(outcome) => return Ok(outcome),
                    Err(err) => {
                        eprintln!(
                            "vakhta-runner: persistent worker for {} failed ({}); evicting",
                            session_id, err
                        );
                        worker.shutdown().await;
                        drop(worker);
                        self.evict_entry(session_id, &worker_arc).await;
                        // Only fall through to respawn if nothing had streamed yet.
                        if publisher.streamed_any {
                            return Err(err);
                        }
                    }
                }
            } else {
                drop(worker);
                self.evict_entry(session_id, &worker_arc).await;
            }
        }

        let spawned = PersistentPsiWorker::spawn(
            agent_cmd,
            session_dir,
            session_id,
            epoch,
            jsonl_path,
            initial_model,
            initial_thinking,
            initial_max_tokens,
            llm_shim,
            tool_shim,
            recommended_model,
        )
        .await?;
        let worker_arc = Arc::new(Mutex::new(spawned));
        {
            let mut map = self.workers.lock().await;
            map.insert(session_id.to_string(), Arc::clone(&worker_arc));
        }

        let mut worker = worker_arc.lock().await;
        match worker
            .run_turn(
                client,
                auth_headers,
                session_id,
                host_id,
                request_id,
                prompt,
                publisher,
            )
            .await
        {
            Ok(outcome) => Ok(outcome),
            Err(err) => {
                worker.shutdown().await;
                drop(worker);
                self.evict_entry(session_id, &worker_arc).await;
                Err(err)
            }
        }
    }

    async fn evict_entry(&self, session_id: &str, target: &Arc<Mutex<PersistentPsiWorker>>) {
        let mut map = self.workers.lock().await;
        if let Some(current) = map.get(session_id) {
            if Arc::ptr_eq(current, target) {
                map.remove(session_id);
            }
        }
    }

    /// Evict a cached worker if it belongs to a different epoch.
    /// Returns `true` if a stale-epoch worker was evicted (caller should re-hydrate from CAS).
    pub async fn evict_if_epoch_mismatch(&self, session_id: &str, epoch: u64) -> bool {
        let existing = {
            let map = self.workers.lock().await;
            map.get(session_id).cloned()
        };
        if let Some(worker_arc) = existing {
            let mut worker = worker_arc.lock().await;
            if worker.epoch != epoch {
                eprintln!(
                    "vakhta-runner: evicting persistent worker for {} due to epoch change ({} -> {})",
                    session_id, worker.epoch, epoch
                );
                worker.shutdown().await;
                drop(worker);
                self.evict_entry(session_id, &worker_arc).await;
                return true;
            }
        }
        false
    }

    /// Return every session ID with a live (or currently executing) persistent worker.
    pub async fn active_session_ids(&self) -> Vec<String> {
        let snapshot: Vec<(String, Arc<Mutex<PersistentPsiWorker>>)> = {
            let map = self.workers.lock().await;
            map.iter()
                .map(|(k, v)| (k.clone(), Arc::clone(v)))
                .collect()
        };
        let mut live = Vec::new();
        for (sid, worker_arc) in snapshot {
            match worker_arc.try_lock() {
                Ok(mut worker) => {
                    if worker.is_alive() {
                        live.push(sid);
                    }
                }
                Err(_) => {
                    // Currently executing a turn.
                    live.push(sid);
                }
            }
        }
        live
    }

    /// Shut down and remove the cached worker for `session_id` (e.g. when deleted).
    pub async fn evict_session(&self, session_id: &str) {
        let existing = {
            let mut map = self.workers.lock().await;
            map.remove(session_id)
        };
        if let Some(worker_arc) = existing {
            let mut worker = worker_arc.lock().await;
            eprintln!(
                "vakhta-runner: evicting persistent psi worker for deleted session={} pid={:?}",
                session_id, worker.pid
            );
            worker.shutdown().await;
        }
    }

    /// Gracefully shut down every cached persistent worker (called on runner exit).
    pub async fn shutdown_all(&self) {
        let snapshot: Vec<(String, Arc<Mutex<PersistentPsiWorker>>)> = {
            let mut map = self.workers.lock().await;
            map.drain().collect()
        };
        for (sid, worker_arc) in snapshot {
            let mut worker = worker_arc.lock().await;
            eprintln!(
                "vakhta-runner: shutting down persistent psi worker session={} pid={:?}",
                sid, worker.pid
            );
            worker.shutdown().await;
        }
    }

    /// Reap idle persistent workers whose last activity exceeded `idle_ttl`.
    pub async fn reap_idle(&self) -> usize {
        if self.idle_ttl.is_zero() {
            return 0;
        }
        let snapshot: Vec<(String, Arc<Mutex<PersistentPsiWorker>>)> = {
            let map = self.workers.lock().await;
            map.iter()
                .map(|(k, v)| (k.clone(), Arc::clone(v)))
                .collect()
        };
        let mut reaped = 0;
        for (sid, worker_arc) in snapshot {
            if let Ok(mut worker) = worker_arc.try_lock() {
                if !worker.is_alive() || worker.is_idle_past(self.idle_ttl) {
                    eprintln!(
                        "vakhta-runner: reaping idle persistent psi worker session={} pid={:?}",
                        sid, worker.pid
                    );
                    worker.shutdown().await;
                    drop(worker);
                    self.evict_entry(&sid, &worker_arc).await;
                    reaped += 1;
                }
            }
        }
        reaped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_prefixed_harness_protocol_lines_and_ignores_noise() {
        assert_eq!(parse_harness_stdout_line("random print output"), None);
        assert_eq!(parse_harness_stdout_line(""), None);

        let ready = parse_harness_stdout_line(&format!(
            "{HARNESS_EVENT_PREFIX}{{\"event\":\"ready\",\"model\":\"claude-opus-5-5\"}}"
        ));
        assert_eq!(
            ready,
            Some(HarnessProtocolMessage::Ready {
                model: "claude-opus-5-5".to_string()
            })
        );

        let tc = parse_harness_stdout_line(&format!(
            "{HARNESS_EVENT_PREFIX}{{\"event\":\"tool_call\",\"data\":{{\"id\":\"tc-1\",\"tool\":\"bash\",\"input\":{{\"command\":\"uname -m\"}}}}}}"
        ));
        assert!(matches!(
            tc,
            Some(HarnessProtocolMessage::PsiEvent(ParsedPsiEvent::ToolCall {
                ref id,
                ref tool,
                ..
            })) if id == "tc-1" && tool == "bash"
        ));

        let done = parse_harness_stdout_line(&format!(
            "{HARNESS_EVENT_PREFIX}{{\"event\":\"turn_complete\",\"request_id\":\"r1\",\"ok\":true,\"reply\":\"done\",\"model\":\"claude-opus-5-5\"}}"
        ));
        assert_eq!(
            done,
            Some(HarnessProtocolMessage::TurnComplete {
                request_id: "r1".to_string(),
                ok: true,
                reply: "done".to_string(),
                model: "claude-opus-5-5".to_string(),
                asked_user: false,
            })
        );

        let q = parse_harness_stdout_line(&format!(
            "{HARNESS_EVENT_PREFIX}{{\"event\":\"agent_question\",\"request_id\":\"r1\",\"data\":{{\"question\":\"Use Raft?\",\"options\":[\"Yes\",\"No\"],\"source\":\"ask_user\"}}}}"
        ));
        assert_eq!(
            q,
            Some(HarnessProtocolMessage::AgentQuestion {
                request_id: "r1".to_string(),
                question: "Use Raft?".to_string(),
                options: vec!["Yes".to_string(), "No".to_string()],
                source: "ask_user".to_string(),
            })
        );
    }

    #[test]
    fn trailing_question_detector_matches_real_questions_and_ignores_code_and_urls() {
        assert_eq!(
            extract_trailing_question("Done with setup.\n\nShould I deploy to uz801-1 now?"),
            Some("Should I deploy to uz801-1 now?".to_string())
        );
        assert_eq!(
            extract_trailing_question(
                "Here is a block:\n```\nlet x = foo?;\n```\nAll tests passed."
            ),
            None
        );
        assert_eq!(
            extract_trailing_question("See https://example.com/search?"),
            None
        );
        assert_eq!(
            extract_trailing_question("Which branch should I target: **main** or **dev**?"),
            Some("Which branch should I target: **main** or **dev**?".to_string())
        );
    }

    #[tokio::test]
    async fn pool_reuses_worker_across_turns_and_evicts_on_epoch_change_and_idle() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = std::env::temp_dir().join(format!(
            "vakhta-worker-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp).unwrap();

        let fake_psi = tmp.join("fake-psi.sh");
        let script = r#"#!/bin/sh
model="${VAKHTA_INITIAL_MODEL:-claude-sonnet-5-5}"
printf '\036VAKHTA:{"event":"ready","model":"%s"}\n' "$model"
while IFS= read -r line; do
  case "$line" in
    *'"op":"shutdown"'*)
      printf '\036VAKHTA:{"event":"bye"}\n'
      exit 0
      ;;
    *'"op":"turn"'*)
      if printf '%s' "$line" | grep -q '/model claude-opus-5-5'; then
        model="claude-opus-5-5"
      fi
      printf '\036VAKHTA:{"event":"turn_complete","request_id":"r","ok":true,"reply":"pid=%s model=%s","model":"%s"}\n' "$$" "$model" "$model"
      ;;
  esac
done
"#;
        std::fs::write(&fake_psi, script).unwrap();
        let mut perms = std::fs::metadata(&fake_psi).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_psi, perms).unwrap();

        let client = vakhta_client::VakhtaClient::connect(&vakhta_client::ClientConnectionConfig {
            server: "http://127.0.0.1:9".to_string(),
            tls_ca: None,
            tls_cert: None,
            tls_key: None,
        })
        .unwrap();
        let headers: Vec<(&'static str, String)> = Vec::new();
        let pool = SessionWorkerPool::new(Duration::from_millis(60));
        let jsonl = tmp.join("sess-1.jsonl");

        let mut pub1 = TurnStreamPublisher::new(
            client.clone(),
            headers.clone(),
            "sess-1".to_string(),
            1,
            "req-1".to_string(),
            "test-host".to_string(),
        );
        let out1 = pool
            .execute_turn(
                &client,
                &headers,
                "test-host",
                fake_psi.to_str().unwrap(),
                &tmp,
                "sess-1",
                1,
                &jsonl,
                Some("claude-sonnet-5-5"),
                None,
                None,
                None,
                None,
                None,
                "req-1",
                "/model claude-opus-5-5",
                &mut pub1,
            )
            .await
            .unwrap();
        assert_eq!(out1.exit_code, 0);
        assert_eq!(out1.effective_model.as_deref(), Some("claude-opus-5-5"));
        let pid1 = out1.worker_pid.expect("pid1");
        assert_eq!(pool.active_session_ids().await, vec!["sess-1".to_string()]);

        let mut pub2 = TurnStreamPublisher::new(
            client.clone(),
            headers.clone(),
            "sess-1".to_string(),
            1,
            "req-2".to_string(),
            "test-host".to_string(),
        );
        let out2 = pool
            .execute_turn(
                &client,
                &headers,
                "test-host",
                fake_psi.to_str().unwrap(),
                &tmp,
                "sess-1",
                1,
                &jsonl,
                Some("claude-sonnet-5-5"),
                None,
                None,
                None,
                None,
                None,
                "req-2",
                "status",
                &mut pub2,
            )
            .await
            .unwrap();
        // Same persistent process, sticky in-process model state!
        assert_eq!(out2.worker_pid, Some(pid1));
        assert_eq!(out2.effective_model.as_deref(), Some("claude-opus-5-5"));

        // Epoch change evicts old worker and spawns a fresh process.
        let mut pub3 = TurnStreamPublisher::new(
            client.clone(),
            headers.clone(),
            "sess-1".to_string(),
            2,
            "req-3".to_string(),
            "test-host".to_string(),
        );
        let out3 = pool
            .execute_turn(
                &client,
                &headers,
                "test-host",
                fake_psi.to_str().unwrap(),
                &tmp,
                "sess-1",
                2,
                &jsonl,
                Some("claude-sonnet-5-5"),
                None,
                None,
                None,
                None,
                None,
                "req-3",
                "status",
                &mut pub3,
            )
            .await
            .unwrap();
        assert_ne!(out3.worker_pid, Some(pid1));

        // Idle TTL reaps the resident worker cleanly.
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(pool.reap_idle().await, 1);
        assert!(pool.active_session_ids().await.is_empty());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn persistent_worker_never_passes_no_session_and_harness_enables_session_persistence() {
        use std::os::unix::fs::PermissionsExt;

        assert!(
            PSI_PERSISTENT_HARNESS_LUA.contains("psi.no_session = false"),
            "PSI_PERSISTENT_HARNESS_LUA must explicitly set psi.no_session = false"
        );

        let tmp = std::env::temp_dir().join(format!(
            "vakhta-worker-args-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp).unwrap();

        let args_log = tmp.join("spawn-args.txt");
        let fake_psi = tmp.join("fake-psi-args.sh");
        let script = format!(
            "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > '{}'\nprintf '\\036VAKHTA:{{\"event\":\"ready\",\"model\":\"test-model\"}}\\n'\nwhile IFS= read -r line; do\n  case \"$line\" in\n    *'\"op\":\"shutdown\"'*) printf '\\036VAKHTA:{{\"event\":\"bye\"}}\\n'; exit 0 ;;\n  esac\ndone\n",
            args_log.display()
        );
        std::fs::write(&fake_psi, script).unwrap();
        let mut perms = std::fs::metadata(&fake_psi).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_psi, perms).unwrap();

        let jsonl = tmp.join("sess-persist.jsonl");
        let mut worker = PersistentPsiWorker::spawn(
            fake_psi.to_str().unwrap(),
            &tmp,
            "sess-persist",
            1,
            &jsonl,
            Some("test-model"),
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .expect("spawn fake persistent worker");
        worker.shutdown().await;

        let captured = std::fs::read_to_string(&args_log).expect("read captured args");
        let argv: Vec<&str> = captured.lines().collect();
        assert!(
            !argv.is_empty(),
            "expected spawn argv to include harness eval flag"
        );
        assert!(
            !argv.iter().any(|arg| arg.contains("--no-session")),
            "PersistentPsiWorker spawn args must never contain --no-session, got: {argv:?}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
