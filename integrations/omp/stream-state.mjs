const MAX_CARD_CHARS = 12_000;
const MAX_INFLIGHT_CHARS = 8_000;

export const SPINNER_FRAMES = [
  "⠋",
  "⠙",
  "⠹",
  "⠸",
  "⠼",
  "⠴",
  "⠦",
  "⠧",
  "⠇",
  "⠏",
];
// Zero-width space keeps omp's WidgetLine from collapsing blank spacer rows.
export const WIDGET_SPACER_LINE = "\u200b";

function formatElapsed(startedAt, nowMs = Date.now()) {
  if (!startedAt || typeof startedAt !== "number") return "";
  const secs = Math.max(0, Math.floor((nowMs - startedAt) / 1000));
  if (secs < 1) return "";
  if (secs < 60) return ` (${secs}s)`;
  const mins = Math.floor(secs / 60);
  const rem = secs % 60;
  return ` (${mins}m ${String(rem).padStart(2, "0")}s)`;
}

function truncate(text, maxChars) {
  if (!text || text.length <= maxChars) return text ?? "";
  return `${text.slice(0, maxChars)}\n… [truncated ${text.length - maxChars} chars]`;
}

function tailText(text, maxChars) {
  if (!text || text.length <= maxChars) return text ?? "";
  return `…${text.slice(text.length - maxChars)}`;
}

function compactOneLine(text, maxChars = 96) {
  const oneLine = String(text ?? "")
    .replace(/\s+/g, " ")
    .trim();
  if (oneLine.length <= maxChars) return oneLine;
  return `${oneLine.slice(0, Math.max(0, maxChars - 1))}…`;
}

export function createAttachedState(sessionMeta, options = {}) {
  const session = sessionMeta?.session ?? sessionMeta ?? {};
  const classification = sessionMeta?.classification ?? {};
  return {
    sessionId: session.session_id ?? options.sessionId ?? "unknown",
    hostId: session.host_id ?? "unassigned",
    pinnedHostId: session.pinned_host_id ?? null,
    epoch: session.epoch ?? 0,
    status: session.status ?? "active",
    group: classification.group ?? "ungrouped",
    facet: classification.facet ?? "general",
    readOnly: Boolean(options.readOnly),
    driverMode: Boolean(options.driverMode),
    toolLocality: options.toolLocality ?? null,
    connected: Boolean(options.driverMode),
    reconnecting: false,
    lastSeq: options.sinceSeq ?? 0,
    pendingPrompt: null,
    activityStartedAt: null,
    inFlight: null,
    lastError: null,
  };
}

export function isActivityInProgress(state) {
  if (!state) return false;
  if (state.inFlight && !state.inFlight.done) return true;
  if (state.pendingPrompt) return true;
  if (!state.connected) return true;
  return false;
}

export function describeActivity(state, nowMs = Date.now()) {
  if (!state) return "";
  const elapsed = formatElapsed(state.activityStartedAt, nowMs);
  if (state.inFlight && !state.inFlight.done) {
    const fl = state.inFlight;
    const runningTools = [];
    for (const key of fl.toolOrder) {
      const tool = fl.tools.get(key);
      if (tool && (tool.status === "running" || tool.status === "streaming")) {
        if (tool.name && !runningTools.includes(tool.name)) {
          runningTools.push(tool.name);
        }
      }
    }
    if (runningTools.length > 0) {
      return `running ${runningTools.slice(0, 2).join(", ")}…${elapsed}`;
    }
    if (fl.text) return `streaming response…${elapsed}`;
    if (fl.thinking) return `thinking…${elapsed}`;
    if (fl.toolOrder.length > 0) return `processing tool output…${elapsed}`;
    return `working…${elapsed}`;
  }
  if (state.pendingPrompt) {
    const host = state.hostId === "unassigned" ? "runner" : state.hostId;
    return `waiting for ${host}…${elapsed}`;
  }
  if (!state.connected) {
    return state.reconnecting ? "reconnecting…" : "connecting…";
  }
  return "";
}

function ensureInFlight(state, requestId) {
  const reqId = requestId || "live";
  if (!state.inFlight || state.inFlight.requestId !== reqId) {
    state.inFlight = {
      requestId: reqId,
      thinking: "",
      text: "",
      tools: new Map(),
      toolOrder: [],
      done: false,
    };
  }
  return state.inFlight;
}

export function formatDeltaCard(sessionId, delta, casOutput) {
  const kind = delta?.kind ?? "event";
  const seq = delta?.seq ?? 0;
  const epoch = delta?.epoch ?? 0;
  const payload =
    delta?.payload && typeof delta.payload === "object" ? delta.payload : {};
  const header = `[vakhta ${sessionId} #${seq} e${epoch}]`;

  switch (kind) {
    case "steering_applied": {
      const by = payload.requested_by || "operator";
      const prompt = payload.prompt ?? delta.summary ?? "";
      return {
        kind,
        seq,
        content: `${header} steer (${by})\n> ${String(prompt).replace(/\n/g, "\n> ")}`,
      };
    }
    case "tool_call": {
      const toolName = payload.tool_name || payload.op || "tool";
      const body = casOutput
        ? truncate(casOutput.trim(), MAX_CARD_CHARS)
        : delta.summary || "";
      return {
        kind,
        seq,
        content: `${header} tool_call ${toolName}\n${body}`,
      };
    }
    case "tool_result": {
      const toolName = payload.tool_name || payload.op || "tool";
      const status = payload.is_error ? "error" : "ok";
      const body = casOutput
        ? truncate(casOutput.trim(), MAX_CARD_CHARS)
        : delta.summary || "";
      return {
        kind,
        seq,
        content: `${header} tool_result ${toolName} (${status})\n${body}`,
      };
    }
    case "turn_digest": {
      const host = payload.host_id ? ` on ${payload.host_id}` : "";
      const model = payload.model ? ` (${payload.model})` : "";
      const exit =
        payload.exit_code !== undefined && payload.exit_code !== 0
          ? ` [exit ${payload.exit_code}]`
          : "";
      const body = truncate(
        (casOutput || delta.summary || "").trim(),
        MAX_CARD_CHARS,
      );
      return {
        kind,
        seq,
        content: `${header} response${host}${model}${exit}\n\n${body}`,
      };
    }
    case "migrated":
    case "status_changed":
    case "error": {
      return {
        kind,
        seq,
        content: `${header} ${kind}: ${delta.summary || ""}`,
      };
    }
    default:
      return {
        kind,
        seq,
        content: `${header} ${kind}: ${delta.summary || ""}`,
      };
  }
}

/**
 * Apply one NDJSON event from `vakhta attach --json` to attached state.
 * Returns whether the widget/status changed and an optional transcript card.
 */
export function applyStreamEvent(state, evt) {
  if (!evt || typeof evt !== "object") {
    return { widgetChanged: false, statusChanged: false, card: null };
  }

  if (evt.event === "connected") {
    state.connected = true;
    state.reconnecting = false;
    state.lastError = null;
    return { widgetChanged: true, statusChanged: true, card: null };
  }

  if (evt.event === "stream_chunk" && evt.chunk) {
    const chunk = evt.chunk;
    state.connected = true;
    state.pendingPrompt = null;
    if (typeof chunk.epoch === "number" && chunk.epoch > state.epoch) {
      state.epoch = chunk.epoch;
    }

    const fl = ensureInFlight(state, chunk.request_id);
    switch (chunk.kind) {
      case "turn_start":
        fl.done = false;
        if (!state.activityStartedAt) state.activityStartedAt = Date.now();
        break;
      case "thinking_delta":
        if (chunk.text) {
          fl.thinking = tailText(fl.thinking + chunk.text, MAX_INFLIGHT_CHARS);
        }
        break;
      case "assistant_text_delta":
      case "text_delta":
        if (chunk.text) {
          fl.text = tailText(fl.text + chunk.text, MAX_INFLIGHT_CHARS);
        }
        break;
      case "tool_output_delta": {
        const key =
          chunk.tool_call_id ||
          chunk.tool_name ||
          fl.toolOrder[fl.toolOrder.length - 1] ||
          "tool";
        if (!fl.tools.has(key)) {
          fl.toolOrder.push(key);
          fl.tools.set(key, {
            name: chunk.tool_name || "tool",
            args: "",
            status: "running",
            result: "",
          });
        }
        const entry = fl.tools.get(key);
        if (chunk.text) {
          entry.result = compactOneLine(
            tailText(`${entry.result}${chunk.text}`, 240),
            120,
          );
        }
        break;
      }
      case "tool_call_delta": {
        const key = chunk.tool_call_id || chunk.tool_name || "tool";
        if (!fl.tools.has(key)) {
          fl.tools.set(key, {
            name: chunk.tool_name || "tool",
            args: "",
            status: "streaming",
            result: "",
          });
          fl.toolOrder.push(key);
        }
        const entry = fl.tools.get(key);
        if (chunk.tool_name) entry.name = chunk.tool_name;
        if (chunk.text) entry.args = tailText(entry.args + chunk.text, 512);
        break;
      }
      case "tool_call": {
        const key =
          chunk.tool_call_id ||
          chunk.tool_name ||
          `tool-${fl.toolOrder.length}`;
        const args =
          chunk.arguments !== undefined && chunk.arguments !== null
            ? typeof chunk.arguments === "string"
              ? chunk.arguments
              : JSON.stringify(chunk.arguments)
            : "";
        if (!fl.tools.has(key)) fl.toolOrder.push(key);
        fl.tools.set(key, {
          name: chunk.tool_name || "tool",
          args: compactOneLine(args, 120),
          status: "running",
          result: "",
        });
        break;
      }
      case "tool_result": {
        const key =
          chunk.tool_call_id ||
          chunk.tool_name ||
          fl.toolOrder[fl.toolOrder.length - 1] ||
          "tool";
        if (!fl.tools.has(key)) {
          fl.toolOrder.push(key);
          fl.tools.set(key, {
            name: chunk.tool_name || "tool",
            args: "",
            status: "done",
            result: "",
          });
        }
        const entry = fl.tools.get(key);
        entry.status = chunk.is_error ? "error" : "ok";
        if (chunk.text) entry.result = compactOneLine(chunk.text, 120);
        break;
      }
      case "turn_end":
        fl.done = true;
        state.activityStartedAt = null;
        break;
      default:
        break;
    }
    return { widgetChanged: true, statusChanged: false, card: null };
  }

  if (evt.event === "delta" && evt.delta) {
    const delta = evt.delta;
    state.connected = true;
    state.lastError = null;
    if (typeof delta.seq === "number" && delta.seq > state.lastSeq) {
      state.lastSeq = delta.seq;
    }
    if (typeof delta.epoch === "number" && delta.epoch > state.epoch) {
      state.epoch = delta.epoch;
    }
    let statusChanged = false;
    const payload =
      delta.payload && typeof delta.payload === "object" ? delta.payload : {};

    if (delta.kind === "migrated" && payload.to_host) {
      state.hostId = payload.to_host;
      statusChanged = true;
    } else if (delta.kind === "status_changed" && payload.status) {
      state.status = payload.status;
      if (payload.status === "pending") state.hostId = "unassigned";
      statusChanged = true;
    } else if (delta.kind === "steering_applied") {
      state.pendingPrompt = compactOneLine(
        payload.prompt ?? delta.summary ?? "",
        80,
      );
      if (!state.activityStartedAt) state.activityStartedAt = Date.now();
    } else if (delta.kind === "turn_digest") {
      state.pendingPrompt = null;
      state.activityStartedAt = null;
      if (
        state.inFlight &&
        (!payload.request_id || state.inFlight.requestId === payload.request_id)
      ) {
        state.inFlight = null;
      }
    }

    const card = formatDeltaCard(
      state.sessionId,
      delta,
      evt.cas_output ?? null,
    );
    return { widgetChanged: true, statusChanged, card };
  }

  if (evt.event === "raw" && evt.text) {
    return {
      widgetChanged: false,
      statusChanged: false,
      card: {
        kind: "raw",
        seq: state.lastSeq,
        content: `[vakhta ${state.sessionId}] ${evt.text}`,
      },
    };
  }

  return { widgetChanged: false, statusChanged: false, card: null };
}

export function renderStatusText(state, options = {}) {
  if (!state) return undefined;
  const active = isActivityInProgress(state);
  const frame =
    SPINNER_FRAMES[
      Math.abs(Number(options.spinnerFrame ?? 0)) % SPINNER_FRAMES.length
    ];
  const dot = active
    ? frame
    : state.connected
      ? "●"
      : state.reconnecting
        ? "◌"
        : "○";
  const host = state.hostId === "unassigned" ? "pool" : state.hostId;
  const pin = state.pinnedHostId ? " pinned" : "";
  const mode = state.readOnly
    ? " [RO]"
    : state.driverMode
      ? ` [driver · tools=${state.toolLocality || "remote"}]`
      : "";
  let activity = "";
  if (state.lastError) {
    activity = ` · ! ${compactOneLine(state.lastError, 48)}`;
  } else if (active) {
    const desc = describeActivity(state, options.nowMs);
    if (desc) activity = ` · ${desc}`;
  }
  return `vakhta ${dot} ${state.sessionId} (${host}${pin})${mode}${activity}`;
}

export function renderWidgetLines(state, options = {}) {
  if (!state) return undefined;
  // In native session mirror mode, live thinking, tool calls, and assistant
  // text render directly in the omp transcript. Keep only a compact 1-line
  // spinner when active plus a single blank spacer row above the input field.
  if (options.nativeMode) {
    if (isActivityInProgress(state)) {
      const frame =
        SPINNER_FRAMES[
          Math.abs(Number(options.spinnerFrame ?? 0)) % SPINNER_FRAMES.length
        ];
      const desc = describeActivity(state, options.nowMs) || "working…";
      return [`  ${frame} vakhta · ${desc}`, WIDGET_SPACER_LINE];
    }
    if (state.lastError) {
      return [
        `  ! vakhta · ${compactOneLine(state.lastError, 110)}`,
        WIDGET_SPACER_LINE,
      ];
    }
    return [WIDGET_SPACER_LINE];
  }
  const maxLines = options.maxLines ?? 14;
  const fl = state.inFlight;
  const dot = state.connected ? "●" : state.reconnecting ? "◌" : "○";
  const host = state.hostId === "unassigned" ? "<pool>" : state.hostId;
  const pin = state.pinnedHostId ? " pinned" : "";
  const mode = state.readOnly ? "READ-ONLY" : "STEER";
  const lines = [
    `vakhta ${dot} ${state.sessionId}  host=${host}${pin}  epoch=${state.epoch}  seq=${state.lastSeq}  [${mode}]`,
    state.readOnly
      ? "  observing live stream · /vakhta attach <id> for write · /vakhta switch · /vakhta detach"
      : "  type any prompt to steer this session · /vakhta switch · /vakhta detach",
  ];

  if (state.lastError) {
    lines.push(`  ! ${compactOneLine(state.lastError, 110)}`);
  }

  if (fl) {
    if (fl.thinking && !fl.text && fl.toolOrder.length === 0) {
      const thinkLines = fl.thinking.trim().split(/\r?\n/).slice(-2);
      for (const l of thinkLines) {
        lines.push(`  [thinking] ${compactOneLine(l, 110)}`);
      }
    }
    for (const key of fl.toolOrder.slice(-4)) {
      const tool = fl.tools.get(key);
      if (!tool) continue;
      const icon =
        tool.status === "ok" ? "✓" : tool.status === "error" ? "✗" : "▸";
      const detail = tool.result
        ? ` -> ${tool.result}`
        : tool.args
          ? `(${tool.args})`
          : "";
      lines.push(`  ${icon} ${tool.name}${detail}`);
    }
    if (fl.text) {
      const remaining = Math.max(2, maxLines - lines.length);
      const textLines = fl.text.replace(/\r/g, "").split("\n");
      const tail = textLines.slice(-remaining);
      for (const l of tail) {
        lines.push(`  ${l.slice(0, 140)}`);
      }
    }
  } else if (state.pendingPrompt) {
    lines.push(`  ▸ waiting for runner response to: ${state.pendingPrompt}`);
  } else if (!state.connected) {
    lines.push("  ◌ connecting to vakhta SSE stream…");
  }

  return lines.slice(0, maxLines);
}

export function renderBelowEditorLines(state, options = {}) {
  if (!state || !options.nativeMode) return undefined;
  const statusLine = renderStatusText(state, options);
  if (!statusLine) return undefined;
  return [WIDGET_SPACER_LINE, statusLine];
}

export function formatSessionRow(entry, attachedId = null) {
  const s = entry?.session ?? {};
  const c = entry?.classification ?? {};
  const mark = s.session_id === attachedId ? "*" : " ";
  const host = s.host_id && s.host_id !== "unassigned" ? s.host_id : "<pool>";
  const pin = s.pinned_host_id ? " pinned" : "";
  const desc = compactOneLine(c.description || "", 64);
  return `${mark} ${s.session_id}  [${s.status ?? "?"}]  ${host}${pin}  e${s.epoch ?? 0}  seq=${Math.max(0, (s.next_seq ?? 1) - 1)}${desc ? `  — ${desc}` : ""}`;
}

export function formatSessionsSummary(entries, attachedId = null) {
  if (!entries || entries.length === 0) {
    return "No vakhta sessions found.";
  }
  const byGroup = new Map();
  for (const entry of entries) {
    const group = entry?.classification?.group || "ungrouped";
    const facet = entry?.classification?.facet || "general";
    const key = `${group} / ${facet}`;
    if (!byGroup.has(key)) byGroup.set(key, []);
    byGroup.get(key).push(entry);
  }
  const lines = [];
  if (attachedId) {
    lines.push(`Attached: ${attachedId}`);
  }
  for (const [groupKey, groupEntries] of byGroup.entries()) {
    lines.push(`\n${groupKey} (${groupEntries.length}):`);
    for (const entry of groupEntries) {
      lines.push(formatSessionRow(entry, attachedId));
    }
  }
  return lines.join("\n").trim();
}

export function formatRunnersSummary(runners) {
  if (!runners || runners.length === 0) {
    return "No vakhta runners registered.";
  }
  const lines = ["Vakhta runners:"];
  for (const r of runners) {
    const state = r.alive ? "alive" : "stale";
    const active = Array.isArray(r.active_sessions)
      ? r.active_sessions.length
      : 0;
    const caps = Array.isArray(r.capabilities) ? r.capabilities.join(",") : "";
    lines.push(
      `  ${r.host_id}  [${state}]  sessions=${active}/${r.max_concurrency ?? "?"}  caps=${caps || "-"}`,
    );
  }
  return lines.join("\n");
}
