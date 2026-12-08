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

function sanitizeSessionFileName(sessionId) {
  return String(sessionId || "session").replace(/[^A-Za-z0-9._-]/g, "_");
}

function isoFromMs(ms) {
  const numeric =
    typeof ms === "number" && Number.isFinite(ms) && ms > 0 ? ms : Date.now();
  return new Date(numeric).toISOString();
}

function parseToolArguments(delta, casOutput) {
  const payload =
    delta?.payload && typeof delta.payload === "object" ? delta.payload : {};
  if (payload.arguments && typeof payload.arguments === "object") {
    return payload.arguments;
  }
  if (typeof payload.arguments === "string") {
    try {
      const parsed = JSON.parse(payload.arguments);
      if (parsed && typeof parsed === "object") return parsed;
    } catch {
      return { raw: payload.arguments };
    }
  }
  if (typeof casOutput === "string" && casOutput.trim()) {
    try {
      const parsed = JSON.parse(casOutput);
      if (parsed && typeof parsed === "object") return parsed;
    } catch {
      return { raw: casOutput.trim() };
    }
  }
  if (Array.isArray(payload.argv)) {
    return { command: payload.argv.join(" ") };
  }
  return delta?.summary ? { summary: delta.summary } : {};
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
  let lastToolName = "tool";
  let messageCount = 0;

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
        // Skip internal PTY lifecycle book-keeping deltas so the native transcript
        // stays focused on conversation turns and real agent tool invocations.
        if (payload.op === "pty_open") break;
        const toolName = String(payload.tool_name || payload.op || "tool");
        const toolCallId = String(payload.tool_call_id || `vkt-tc-${seq}`);
        const args = parseToolArguments(delta, casOutput);
        lastToolCallId = toolCallId;
        lastToolName = toolName;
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
        const toolName = String(
          payload.tool_name || payload.op || lastToolName || "tool",
        );
        const toolCallId = String(
          payload.tool_call_id || lastToolCallId || `vkt-tc-${seq}`,
        );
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
        const text = (casOutput ?? delta.summary ?? "")
          .replace(/^(?:[ \t]*\r?\n)+/, "")
          .trimEnd();
        if (!text) break;
        const exitCode = payload.exit_code;
        const isError = typeof exitCode === "number" && exitCode !== 0;
        pushMessage(`vkt-${seq}`, ts, {
          role: "assistant",
          content: [{ type: "text", text }],
          api: activeApi,
          provider: activeProvider,
          model: activeModel,
          usage: ZERO_USAGE,
          stopReason: isError ? "error" : "stop",
          ...(isError
            ? { errorMessage: `runner turn exited with code ${exitCode}` }
            : {}),
          timestamp: ts,
        });
        break;
      }

      default:
        break;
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
