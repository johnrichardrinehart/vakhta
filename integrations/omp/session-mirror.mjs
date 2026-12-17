import { mkdirSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const ZERO_USAGE = {
  input: 0,
  output: 0,
  cacheRead: 0,
  cacheWrite: 0,
  totalTokens: 0,
  cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
};

export function sanitizeSessionFileName(sessionId) {
  return String(sessionId || "session").replace(/[^A-Za-z0-9._-]/g, "_");
}

function isoFromMs(ms) {
  const numeric =
    typeof ms === "number" && Number.isFinite(ms) && ms > 0 ? ms : Date.now();
  return new Date(numeric).toISOString();
}

function normalizeToolName(rawName) {
  const name = String(rawName || "tool").trim();
  const lower = name.toLowerCase();
  if (lower === "shell" || lower === "sh" || lower === "exec") return "bash";
  return name || "tool";
}

function parseToolArguments(delta, casOutput) {
  const payload =
    delta?.payload && typeof delta.payload === "object" ? delta.payload : {};
  const rawArgs = payload.input ?? payload.arguments;
  if (rawArgs && typeof rawArgs === "object") {
    return rawArgs;
  }
  if (typeof rawArgs === "string" && rawArgs.trim()) {
    try {
      const parsed = JSON.parse(rawArgs);
      if (parsed && typeof parsed === "object") return parsed;
    } catch {
      return { command: rawArgs };
    }
  }
  if (typeof casOutput === "string" && casOutput.trim()) {
    const trimmed = casOutput.trim();
    if (trimmed.startsWith("$ ")) {
      return { command: trimmed.slice(2).trim() };
    }
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === "object") return parsed;
    } catch {
      return { raw: trimmed };
    }
  }
  if (Array.isArray(payload.argv)) {
    return { command: payload.argv.join(" ") };
  }
  return delta?.summary ? { summary: delta.summary } : {};
}

/**
 * Parse legacy psi turn stdout transcripts that inline bash tool executions as:
 *   $ <command (possibly wrapped across lines)>
 *   <output...>
 *   Took <N.N>s
 *
 * Returns an ordered array of `{ kind: "text", text }` and
 * `{ kind: "tool", name: "bash", command, output, isError }` segments.
 */
export function parseLegacyPsiTurnTranscript(rawText) {
  const text = String(rawText ?? "").replace(/\r\n/g, "\n");
  if (
    !/(?:^|\n)[ \t]*\$ /.test(text) ||
    !/(?:^|\n)[ \t]*Took \d+(?:\.\d+)?s\b/.test(text)
  ) {
    return [{ kind: "text", text }];
  }

  const lines = text.split("\n");
  const segments = [];
  let textBuf = [];

  const flushText = () => {
    const joined = textBuf
      .join("\n")
      .replace(/^(?:[ \t]*\n)+/, "")
      .trimEnd();
    textBuf = [];
    if (joined) segments.push({ kind: "text", text: joined });
  };

  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const cmdMatch = line.match(/^[ \t]*\$ (.+)$/);
    if (!cmdMatch) {
      textBuf.push(line);
      i += 1;
      continue;
    }

    // Look ahead for the closing `Took <N.N>s` footer before committing to a tool block.
    let tookIdx = -1;
    for (let j = i + 1; j < lines.length; j += 1) {
      if (/^[ \t]*Took \d+(?:\.\d+)?s[ \t]*$/.test(lines[j])) {
        tookIdx = j;
        break;
      }
      // If another `$ ` starts before `Took`, stop searching for this block only if we didn't find Took.
      if (/^[ \t]*\$ /.test(lines[j])) {
        // Still allow nested `$ ` inside output unless there's no `Took` at all.
        continue;
      }
    }

    if (tookIdx === -1) {
      textBuf.push(line);
      i += 1;
      continue;
    }

    flushText();

    // Psi prints wrapped command lines directly after `$ ...` until the first blank line
    // (or until output begins / `Took ...s`).
    const cmdLines = [cmdMatch[1].trim()];
    let bodyStart = i + 1;
    while (bodyStart < tookIdx) {
      const cur = lines[bodyStart];
      if (cur.trim() === "") {
        bodyStart += 1;
        break;
      }
      if (/^[ \t]*Command exited with code \d+/.test(cur)) {
        break;
      }
      // Continuation lines of a wrapped command are indented or part of the initial non-empty block.
      cmdLines.push(cur.trim());
      bodyStart += 1;
    }

    const command = cmdLines.join(" ").replace(/\s+/g, " ").trim();
    const rawOutLines = lines.slice(bodyStart, tookIdx);
    const outText = rawOutLines
      .join("\n")
      .replace(/^(?:[ \t]*\n)+/, "")
      .trimEnd();
    const isError = /(?:^|\n)[ \t]*Command exited with code [1-9]\d*/.test(
      outText,
    );

    segments.push({
      kind: "tool",
      name: "bash",
      command,
      output: outText || "(no output)",
      isError,
    });
    i = tookIdx + 1;
  }

  flushText();
  return segments.length > 0 ? segments : [{ kind: "text", text }];
}

/**
 * Convert an ordered list of `{ delta, casOutput }` records from a vakhta
 * session into native omp v3 session JSONL entries.
 */
export function buildNativeOmpSessionLines(
  sessionId,
  sessionMeta,
  records,
  options = {},
) {
  const session = sessionMeta?.session ?? sessionMeta ?? {};
  const host =
    session.host_id && session.host_id !== "unassigned"
      ? session.host_id
      : "pool";
  const pin = session.pinned_host_id ? " pinned" : "";
  const createdMs = session.created_at_ms ?? Date.now();
  const cwd = options.cwd || process.cwd();
  const activeProvider = options.provider || "anthropic";
  const activeModel = options.model || "claude-sonnet-4-5";
  const activeApi = options.api || "anthropic-messages";

  const lines = [
    JSON.stringify({
      type: "session",
      version: 3,
      id: `vakhta-${sanitizeSessionFileName(sessionId)}`,
      timestamp: isoFromMs(createdMs),
      cwd,
      title: `vakhta: ${sessionId} (${host}${pin})`,
      titleSource: "user",
    }),
  ];

  const sorted = [...records].sort(
    (a, b) => (a?.delta?.seq ?? 0) - (b?.delta?.seq ?? 0),
  );

  // Track which request_ids already emitted structured tool_call deltas so
  // legacy inline `$ ... Took 0.1s` parsing is only used when needed.
  const structuredToolRequests = new Set();
  for (const r of sorted) {
    const d = r?.delta;
    if (d?.kind === "tool_call" && d.payload?.op !== "pty_open") {
      const reqId = d.payload?.request_id;
      if (typeof reqId === "string" && reqId) structuredToolRequests.add(reqId);
    }
  }

  let parentId = null;
  if (options.provider && options.model) {
    const modelEntryId = "vkt-model";
    lines.push(
      JSON.stringify({
        type: "model_change",
        id: modelEntryId,
        parentId: null,
        timestamp: isoFromMs(createdMs),
        model: `${options.provider}/${options.model}`,
        resolvedModelIsFallback: false,
      }),
    );
    parentId = modelEntryId;
  }

  let lastToolCallId = null;
  let lastToolName = "bash";
  let messageCount = 0;
  const pendingToolCalls = new Map();

  const pushMessage = (id, timestampMs, message) => {
    lines.push(
      JSON.stringify({
        type: "message",
        id,
        parentId,
        timestamp: isoFromMs(timestampMs),
        message,
      }),
    );
    parentId = id;
    messageCount += 1;
  };

  for (const record of sorted) {
    const delta = record?.delta;
    if (!delta || typeof delta !== "object") continue;
    const seq = delta.seq ?? messageCount + 1;
    const ts = delta.timestamp_ms ?? Date.now();
    const payload =
      delta.payload && typeof delta.payload === "object" ? delta.payload : {};
    const casOutput =
      typeof record.casOutput === "string" ? record.casOutput : null;

    switch (delta.kind) {
      case "steering_applied": {
        pendingToolCalls.clear();
        const prompt = String(payload.prompt ?? delta.summary ?? "").trim();
        if (!prompt) break;
        pushMessage(`vkt-${seq}`, ts, {
          role: "user",
          content: [{ type: "text", text: prompt }],
          attribution: "user",
          timestamp: ts,
        });
        break;
      }

      case "tool_call": {
        if (payload.op === "pty_open") break;
        const toolName = normalizeToolName(
          payload.tool || payload.tool_name || payload.op,
        );
        const toolCallId = String(payload.tool_call_id || `vkt-tc-${seq}`);
        const args = parseToolArguments(delta, casOutput);
        lastToolCallId = toolCallId;
        lastToolName = toolName;
        pendingToolCalls.set(toolCallId, { toolName, ts });
        pushMessage(`vkt-${seq}`, ts, {
          role: "assistant",
          content: [
            {
              type: "toolCall",
              id: toolCallId,
              name: toolName,
              arguments: args,
            },
          ],
          api: activeApi,
          provider: activeProvider,
          model: activeModel,
          usage: ZERO_USAGE,
          stopReason: "toolUse",
          timestamp: ts,
        });
        break;
      }

      case "tool_result": {
        if (payload.op === "pty_close") break;
        const toolName = normalizeToolName(
          payload.tool || payload.tool_name || payload.op || lastToolName,
        );
        const toolCallId = String(
          payload.tool_call_id || lastToolCallId || `vkt-tc-${seq}`,
        );
        pendingToolCalls.delete(toolCallId);
        const text =
          (casOutput ?? delta.summary ?? "").trim() || "(empty tool output)";
        pushMessage(`vkt-${seq}`, ts, {
          role: "toolResult",
          toolCallId,
          toolName,
          content: [{ type: "text", text }],
          isError: Boolean(payload.is_error),
          timestamp: ts,
        });
        break;
      }

      case "turn_digest": {
        pendingToolCalls.clear();
        const rawText = (casOutput ?? delta.summary ?? "")
          .replace(/^(?:[ \t]*\r?\n)+/, "")
          .trimEnd();
        const thinkingText =
          typeof payload.thinking === "string" ? payload.thinking.trim() : "";
        if (!rawText && !thinkingText) break;

        const exitCode = payload.exit_code;
        const isError = typeof exitCode === "number" && exitCode !== 0;
        const reqId =
          typeof payload.request_id === "string" ? payload.request_id : "";
        const hasStructuredTools = reqId && structuredToolRequests.has(reqId);

        const segments = hasStructuredTools
          ? [{ kind: "text", text: rawText }]
          : parseLegacyPsiTurnTranscript(rawText);

        let subIdx = 0;
        let attachedThinking = false;
        for (const seg of segments) {
          subIdx += 1;
          if (seg.kind === "tool") {
            const tcId = `vkt-legacy-${seq}-${subIdx}`;
            const callContent = [];
            if (thinkingText && !attachedThinking) {
              callContent.push({ type: "thinking", thinking: thinkingText });
              attachedThinking = true;
            }
            callContent.push({
              type: "toolCall",
              id: tcId,
              name: seg.name,
              arguments: { command: seg.command },
            });
            pushMessage(`vkt-${seq}-c${subIdx}`, ts, {
              role: "assistant",
              content: callContent,
              api: activeApi,
              provider: activeProvider,
              model: activeModel,
              usage: ZERO_USAGE,
              stopReason: "toolUse",
              timestamp: ts,
            });
            pushMessage(`vkt-${seq}-r${subIdx}`, ts, {
              role: "toolResult",
              toolCallId: tcId,
              toolName: seg.name,
              content: [{ type: "text", text: seg.output }],
              isError: Boolean(seg.isError),
              timestamp: ts,
            });
          } else if (seg.text) {
            const content = [];
            if (thinkingText && !attachedThinking) {
              content.push({ type: "thinking", thinking: thinkingText });
              attachedThinking = true;
            }
            content.push({ type: "text", text: seg.text });
            pushMessage(
              subIdx === 1 ? `vkt-${seq}` : `vkt-${seq}-t${subIdx}`,
              ts,
              {
                role: "assistant",
                content,
                api: activeApi,
                provider: activeProvider,
                model: activeModel,
                usage: ZERO_USAGE,
                stopReason: isError ? "error" : "stop",
                ...(isError
                  ? { errorMessage: `runner turn exited with code ${exitCode}` }
                  : {}),
                timestamp: ts,
              },
            );
          }
        }
        break;
      }

      default:
        break;
    }
  }

  // Pair any in-flight tool_call deltas that have not finished yet with a
  // synthetic pending toolResult so omp renders them natively in real time
  // instead of dropping dangling tool calls during session load.
  for (const [toolCallId, meta] of pendingToolCalls.entries()) {
    pushMessage(`vkt-pending-${toolCallId}`, meta.ts, {
      role: "toolResult",
      toolCallId,
      toolName: meta.toolName,
      content: [{ type: "text", text: "Running…" }],
      isError: false,
      timestamp: meta.ts,
    });
  }

  // Stream live in-flight thinking and assistant text directly into the native
  // transcript as a trailing assistant message rather than an editor widget.
  const inFlight = options.inFlight;
  if (inFlight && !inFlight.done) {
    const liveThinking =
      typeof inFlight.thinking === "string" ? inFlight.thinking.trim() : "";
    const liveText =
      typeof inFlight.text === "string"
        ? inFlight.text.replace(/^(?:[ \t]*\r?\n)+/, "").trimEnd()
        : "";
    if (liveThinking || liveText) {
      const content = [];
      if (liveThinking)
        content.push({ type: "thinking", thinking: liveThinking });
      if (liveText) content.push({ type: "text", text: liveText });
      const now = Date.now();
      pushMessage("vkt-live-assistant", now, {
        role: "assistant",
        content,
        api: activeApi,
        provider: activeProvider,
        model: activeModel,
        usage: ZERO_USAGE,
        stopReason: "stop",
        timestamp: now,
      });
    }
  }

  return {
    lines,
    messageCount,
    maxSeq:
      sorted.length > 0 ? (sorted[sorted.length - 1]?.delta?.seq ?? 0) : 0,
  };
}

export function resolveMirrorDir(options = {}) {
  if (options.mirrorDir) return options.mirrorDir;
  const home = options.homeDir || process.env.HOME || homedir();
  return join(home, ".cache", "vakhta-omp", "sessions");
}

/**
 * Atomically write a native omp v3 session mirror JSONL file for a vakhta session.
 */
export function writeNativeSessionMirror(
  sessionId,
  sessionMeta,
  records,
  options = {},
) {
  const dir = resolveMirrorDir(options);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const filePath = join(dir, `${sanitizeSessionFileName(sessionId)}.jsonl`);
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  const built = buildNativeOmpSessionLines(
    sessionId,
    sessionMeta,
    records,
    options,
  );
  writeFileSync(tmpPath, `${built.lines.join("\n")}\n`, {
    encoding: "utf8",
    mode: 0o600,
  });
  renameSync(tmpPath, filePath);
  return {
    filePath,
    messageCount: built.messageCount,
    maxSeq: built.maxSeq,
  };
}
