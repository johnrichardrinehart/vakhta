import { userInfo } from "node:os";
import {
  createSession,
  listRunners,
  listSessions,
  mintWatchUrl,
  pinSession,
  removeSessions,
  runTabRequests,
  spawnAttachStream,
  steerSession,
  unpinSession,
} from "./client.mjs";
import { resolveVakhtaEnv } from "./env.mjs";
import { writeNativeSessionMirror } from "./session-mirror.mjs";
import {
  SPINNER_FRAMES,
  applyStreamEvent,
  createAttachedState,
  formatDeltaCard,
  formatRunnersSummary,
  formatSessionRow,
  formatSessionsSummary,
  isActivityInProgress,
  renderBelowEditorLines,
  renderStatusText,
  renderWidgetLines,
} from "./stream-state.mjs";

export const STATUS_KEY = "vakhta";
export const WIDGET_KEY = "vakhta-live";
export const BELOW_WIDGET_KEY = "vakhta-footer-spacer";
export const CUSTOM_MESSAGE_TYPE = "vakhta-event";

const SUBCOMMANDS = [
  "sessions",
  "attach",
  "switch",
  "detach",
  "new",
  "steer",
  "status",
  "runners",
  "pin",
  "unpin",
  "rm",
  "watch-url",
  "tab-requests",
  "help",
];

const MAX_RECONNECT_ATTEMPTS = 5;

const HELP_TEXT = [
  "vakhta omp plugin commands:",
  "  /vakhta                       Pick or list vakhta sessions",
  "  /vakhta sessions              List all vakhta sessions",
  "  /vakhta attach [id] [--ro] [--since <seq>]",
  "                                Attach omp natively to a session (or open picker)",
  "  /vakhta switch [id] [--ro]    Switch native view to another vakhta session",
  "  /vakhta detach                Detach and restore your previous local omp session",
  "  /vakhta new [--host <h>] [--pin] [--group <g>] [--facet <f>] [--no-attach] [prompt...]",
  "                                Create a new vakhta session and attach immediately",
  "  /vakhta steer [id] <prompt>   Send a one-shot steering prompt",
  "  /vakhta status                Show attached session and vakhta server info",
  "  /vakhta runners               List registered vakhta runners",
  "  /vakhta pin [id] <host> [--force]   Pin a session to a runner host",
  "  /vakhta unpin [id]            Remove host pin from a session",
  "  /vakhta rm <id...>            Remove one or more sessions",
  "  /vakhta watch-url [id]        Mint an ephemeral browser tabnet watch URL",
  "  /vakhta tab-requests [...]    Manage public tabnet access requests",
  "",
  "Shortcuts: /vattach [id], /vdetach",
  "While attached (read-write), normal prompts steer the attached vakhta session.",
  "Slash commands (/...) remain local so you can /vakhta detach or /vakhta switch anytime.",
].join("\n");

/**
 * Split a command argument string with basic single/double quote support.
 */
export function tokenizeArgs(raw) {
  const tokens = [];
  let current = "";
  let quote = null;
  let escaped = false;

  for (const ch of String(raw ?? "")) {
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && quote !== "'") {
      escaped = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      else current += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }
  if (current.length > 0) tokens.push(current);
  return tokens;
}

function buildToolParameters(pi) {
  const Type = pi.typebox?.Type;
  if (Type) {
    return Type.Object({
      action: Type.Union(
        [
          Type.Literal("sessions"),
          Type.Literal("runners"),
          Type.Literal("status"),
          Type.Literal("tail"),
          Type.Literal("new"),
          Type.Literal("steer"),
          Type.Literal("pin"),
          Type.Literal("unpin"),
          Type.Literal("rm"),
        ],
        { description: "Vakhta operation to run" },
      ),
      session_id: Type.Optional(
        Type.String({ description: "Target vakhta session ID" }),
      ),
      prompt: Type.Optional(
        Type.String({ description: "Prompt text for new or steer" }),
      ),
      host: Type.Optional(
        Type.String({ description: "Runner host ID for new or pin" }),
      ),
      pin: Type.Optional(
        Type.Boolean({ description: "Pin newly created session to host" }),
      ),
      force: Type.Optional(
        Type.Boolean({ description: "Force-migrate when pinning" }),
      ),
      group: Type.Optional(
        Type.String({ description: "Classification group for new" }),
      ),
      facet: Type.Optional(
        Type.String({ description: "Classification facet for new" }),
      ),
      limit: Type.Optional(
        Type.Integer({
          minimum: 1,
          maximum: 50,
          description: "Max deltas for tail",
        }),
      ),
    });
  }
  return {
    type: "object",
    properties: {
      action: {
        type: "string",
        enum: [
          "sessions",
          "runners",
          "status",
          "tail",
          "new",
          "steer",
          "pin",
          "unpin",
          "rm",
        ],
      },
      session_id: { type: "string" },
      prompt: { type: "string" },
      host: { type: "string" },
      pin: { type: "boolean" },
      force: { type: "boolean" },
      group: { type: "string" },
      facet: { type: "string" },
      limit: { type: "integer" },
    },
    required: ["action"],
  };
}

function defaultOperatorName() {
  try {
    return `omp:${userInfo().username}`;
  } catch {
    return "omp";
  }
}

function isConversationalDelta(delta) {
  if (!delta) return false;
  if (delta.kind === "steering_applied" || delta.kind === "turn_digest")
    return true;
  if (delta.kind === "tool_call" && delta.payload?.op !== "pty_open")
    return true;
  if (delta.kind === "tool_result" && delta.payload?.op !== "pty_close")
    return true;
  return false;
}

export default function vakhtaExtension(pi, testOptions = {}) {
  const cliOptions = {
    bin: testOptions.bin,
    env: testOptions.env,
    envFile: testOptions.envFile,
    homeDir: testOptions.homeDir,
    timeoutMs: testOptions.timeoutMs,
  };
  const mirrorOptions = {
    homeDir: testOptions.homeDir,
    mirrorDir: testOptions.mirrorDir,
  };
  const reconnectBaseDelayMs = testOptions.reconnectBaseDelayMs ?? 1500;
  const hydrationDebounceMs = testOptions.hydrationDebounceMs ?? 120;
  const spinnerIntervalMs = testOptions.spinnerIntervalMs ?? 120;

  let currentCtx = null;
  let commandCtx = null;
  let attachedState = null;
  let attachedMeta = null;
  let attachHandle = null;
  let reconnectTimer = null;
  let reconnectAttempts = 0;
  let cachedSessions = [];
  let spinnerFrame = 0;
  let spinnerTimer = null;

  // Native session mirror state
  let nativeMirrorActive = false;
  let previousLocalSessionFile = null;
  let hasSavedPreviousSession = false;
  let mirrorRecords = new Map();
  let initialHistoryMaxSeq = 0;
  let internalSwitchDepth = 0;
  let refreshTimer = null;
  let refreshInFlight = false;
  let refreshQueued = false;

  const canUseNativeMirror = (ctx) =>
    Boolean(ctx && typeof ctx.switchSession === "function");

  const stopSpinner = () => {
    if (spinnerTimer) {
      clearInterval(spinnerTimer);
      spinnerTimer = null;
    }
    spinnerFrame = 0;
  };

  const renderUI = (ctx = currentCtx) => {
    if (!ctx?.hasUI) return;
    const renderOpts = {
      nativeMode: nativeMirrorActive,
      spinnerFrame,
    };
    // In native mode, render the footer status inside the belowEditor widget
    // with a leading spacer row so there is breathing room below the input box
    // (omp's setStatus panel renders flush against the cursor line).
    ctx.ui.setStatus(
      STATUS_KEY,
      nativeMirrorActive
        ? undefined
        : renderStatusText(attachedState, renderOpts),
    );
    const lines = attachedState
      ? renderWidgetLines(attachedState, renderOpts)
      : undefined;
    ctx.ui.setWidget(
      WIDGET_KEY,
      lines,
      lines ? { placement: "aboveEditor" } : undefined,
    );
    const belowLines = attachedState
      ? renderBelowEditorLines(attachedState, renderOpts)
      : undefined;
    ctx.ui.setWidget(
      BELOW_WIDGET_KEY,
      belowLines,
      belowLines ? { placement: "belowEditor" } : undefined,
    );
  };

  const syncSpinner = () => {
    if (isActivityInProgress(attachedState)) {
      if (!spinnerTimer) {
        spinnerTimer = setInterval(() => {
          if (!isActivityInProgress(attachedState)) {
            stopSpinner();
            return;
          }
          spinnerFrame = (spinnerFrame + 1) % SPINNER_FRAMES.length;
          renderUI(currentCtx);
        }, spinnerIntervalMs);
        spinnerTimer.unref();
      }
    } else {
      stopSpinner();
    }
  };

  const syncUI = (ctx = currentCtx) => {
    syncSpinner();
    renderUI(ctx);
  };

  const postTranscript = (content, details = {}) => {
    pi.sendMessage(
      {
        customType: CUSTOM_MESSAGE_TYPE,
        content,
        display: true,
        details,
      },
      { triggerTurn: false },
    );
  };

  const notify = (ctx, message, level = "info") => {
    const target = ctx ?? currentCtx;
    if (target?.hasUI) {
      target.ui.notify(message, level);
    }
  };

  const clearTimers = () => {
    stopSpinner();
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (refreshTimer) {
      clearTimeout(refreshTimer);
      refreshTimer = null;
    }
  };

  const stopStream = () => {
    clearTimers();
    if (attachHandle) {
      const handle = attachHandle;
      attachHandle = null;
      handle.stop();
    }
  };

  const runInternalSwitch = async (fn) => {
    internalSwitchDepth += 1;
    try {
      return await fn();
    } finally {
      internalSwitchDepth -= 1;
    }
  };

  const flushNativeMirror = async (ctx = commandCtx ?? currentCtx) => {
    if (!nativeMirrorActive || !attachedState || !canUseNativeMirror(ctx))
      return;
    if (refreshInFlight) {
      refreshQueued = true;
      return;
    }
    refreshInFlight = true;
    try {
      const targetSessionId = attachedState.sessionId;
      const mirror = writeNativeSessionMirror(
        targetSessionId,
        attachedMeta,
        Array.from(mirrorRecords.values()),
        {
          ...mirrorOptions,
          cwd: ctx.cwd || process.cwd(),
          provider: ctx.model?.provider,
          model: ctx.model?.id,
          api: ctx.model?.api,
          inFlight: attachedState.inFlight,
        },
      );
      const draft =
        ctx.hasUI && typeof ctx.ui?.getEditorText === "function"
          ? ctx.ui.getEditorText()
          : "";
      await runInternalSwitch(() => ctx.switchSession(mirror.filePath));
      if (!attachedState || attachedState.sessionId !== targetSessionId) return;
      if (draft && ctx.hasUI && typeof ctx.ui?.setEditorText === "function") {
        ctx.ui.setEditorText(draft);
      }
      syncUI(ctx);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      notify(ctx, `vakhta native view refresh failed: ${msg}`, "warning");
    } finally {
      refreshInFlight = false;
      if (refreshQueued) {
        refreshQueued = false;
        void flushNativeMirror(ctx);
      }
    }
  };

  const scheduleNativeRefresh = (
    immediate = false,
    delayMs = hydrationDebounceMs,
  ) => {
    if (!nativeMirrorActive) return;
    if (immediate) {
      if (refreshTimer) {
        clearTimeout(refreshTimer);
        refreshTimer = null;
      }
      void flushNativeMirror();
      return;
    }
    if (refreshTimer) return;
    refreshTimer = setTimeout(() => {
      refreshTimer = null;
      void flushNativeMirror();
    }, delayMs);
    refreshTimer.unref();
  };

  const detach = async (ctx = currentCtx, options = {}) => {
    const previousId = attachedState?.sessionId ?? null;
    const wasNative = nativeMirrorActive;
    const restoreSessionFile = previousLocalSessionFile;
    const shouldRestoreSession = Boolean(
      wasNative && !options.skipSessionRestore && hasSavedPreviousSession,
    );

    stopStream();
    attachedState = null;
    attachedMeta = null;
    nativeMirrorActive = false;
    mirrorRecords = new Map();
    initialHistoryMaxSeq = 0;
    reconnectAttempts = 0;

    if (!options.keepPreviousLocalSession) {
      previousLocalSessionFile = null;
      hasSavedPreviousSession = false;
    }

    syncUI(ctx);

    if (shouldRestoreSession) {
      const switchCtx = canUseNativeMirror(ctx) ? ctx : commandCtx;
      if (
        restoreSessionFile &&
        switchCtx &&
        typeof switchCtx.switchSession === "function"
      ) {
        try {
          await runInternalSwitch(() =>
            switchCtx.switchSession(restoreSessionFile),
          );
        } catch {
          // Local session file may no longer exist; leave current view intact.
        }
      } else if (switchCtx && typeof switchCtx.newSession === "function") {
        try {
          await runInternalSwitch(() => switchCtx.newSession());
        } catch {
          // Best-effort clean local session restore.
        }
      }
      syncUI(ctx);
    }

    if (previousId && !options.silent) {
      if (!wasNative) {
        postTranscript(
          `[vakhta] detached from ${previousId}. Prompt restored to local omp agent.`,
          { event: "detached", sessionId: previousId },
        );
      }
      notify(ctx, `Detached from vakhta session ${previousId}`, "info");
    }
    return previousId;
  };

  const startStream = (sessionId, sinceSeq, ctx = currentCtx) => {
    stopStream();
    attachHandle = spawnAttachStream(sessionId, {
      ...cliOptions,
      sinceSeq,
      onEvent: (evt) => {
        if (!attachedState || attachedState.sessionId !== sessionId) return;
        reconnectAttempts = 0;

        if (evt.event === "delta" && evt.delta && nativeMirrorActive) {
          const seq = evt.delta.seq ?? 0;
          const prev = mirrorRecords.get(seq);
          const casOutput =
            typeof evt.cas_output === "string"
              ? evt.cas_output
              : (prev?.casOutput ?? null);
          const changedContent =
            !prev ||
            (casOutput !== null && casOutput !== prev.casOutput) ||
            evt.delta.summary !== prev.delta?.summary;
          mirrorRecords.set(seq, { delta: evt.delta, casOutput });

          const { widgetChanged, statusChanged } = applyStreamEvent(
            attachedState,
            evt,
          );
          if (evt.delta.kind === "tool_call" && attachedState.inFlight) {
            attachedState.inFlight = null;
          }
          if (widgetChanged || statusChanged) {
            syncUI(ctx);
          }

          if (isConversationalDelta(evt.delta) && changedContent) {
            const isLiveDelta = seq > initialHistoryMaxSeq;
            const immediate =
              isLiveDelta &&
              (evt.delta.kind === "steering_applied" ||
                evt.delta.kind === "tool_call" ||
                evt.delta.kind === "tool_result" ||
                evt.delta.kind === "turn_digest");
            scheduleNativeRefresh(immediate);
          } else if (
            seq > initialHistoryMaxSeq &&
            (evt.delta.kind === "migrated" ||
              evt.delta.kind === "status_changed")
          ) {
            notify(ctx, `vakhta ${sessionId}: ${evt.delta.summary}`, "info");
          }
          return;
        }

        const { widgetChanged, statusChanged, card } = applyStreamEvent(
          attachedState,
          evt,
        );
        if (nativeMirrorActive && evt.event === "stream_chunk" && evt.chunk) {
          const kind = evt.chunk.kind;
          if (kind === "thinking_delta" || kind === "assistant_text_delta") {
            scheduleNativeRefresh(false, 220);
          }
          syncUI(ctx);
          return;
        }
        if (card && !nativeMirrorActive) {
          postTranscript(card.content, {
            event: "delta",
            sessionId,
            kind: card.kind,
            seq: card.seq,
          });
        }
        if (widgetChanged || statusChanged) {
          syncUI(ctx);
        }
      },
      onError: (err) => {
        if (!attachedState || attachedState.sessionId !== sessionId) return;
        attachedState.connected = false;
        attachedState.lastError = err.message;
        syncUI(ctx);
        notify(ctx, `vakhta attach error: ${err.message}`, "error");
      },
      onClose: ({ code, stderr, stopped }) => {
        if (stopped || !attachedState || attachedState.sessionId !== sessionId)
          return;
        attachedState.connected = false;
        attachedState.lastError =
          stderr || (code ? `stream exited (${code})` : "stream closed");
        if (reconnectAttempts < MAX_RECONNECT_ATTEMPTS) {
          reconnectAttempts += 1;
          attachedState.reconnecting = true;
          syncUI(ctx);
          const delay = reconnectBaseDelayMs * reconnectAttempts;
          reconnectTimer = setTimeout(() => {
            if (!attachedState || attachedState.sessionId !== sessionId) return;
            startStream(sessionId, attachedState.lastSeq, ctx);
          }, delay);
          reconnectTimer.unref();
        } else {
          attachedState.reconnecting = false;
          syncUI(ctx);
          notify(
            ctx,
            `vakhta stream for ${sessionId} disconnected (${attachedState.lastError}); run /vakhta attach ${sessionId} to reconnect.`,
            "warning",
          );
        }
      },
    });
  };

  const refreshSessionsCache = async () => {
    const entries = await listSessions(cliOptions);
    cachedSessions = entries;
    return entries;
  };

  const attachToSession = async (sessionId, options = {}, ctx = currentCtx) => {
    if (canUseNativeMirror(ctx)) {
      commandCtx = ctx;
    }

    let entries = [];
    try {
      entries = await refreshSessionsCache();
    } catch {
      // Allow attaching directly by ID even if listing fails (e.g. scoped guest token).
    }

    const match = entries.find((e) => e?.session?.session_id === sessionId);
    const historyDeltas = Array.isArray(match?.session?.deltas)
      ? match.session.deltas
      : [];
    const historyMaxSeq = historyDeltas.reduce(
      (max, d) => Math.max(max, Number(d?.seq ?? 0)),
      0,
    );

    const useNative = canUseNativeMirror(ctx);

    // Save the user's original local omp session file only on detached -> attached transition,
    // so `/vakhta switch` across multiple remote sessions still detaches back to local omp.
    if (useNative && !hasSavedPreviousSession) {
      previousLocalSessionFile = ctx.sessionManager?.getSessionFile?.() ?? null;
      hasSavedPreviousSession = true;
    }

    if (attachedState) {
      await detach(ctx, {
        silent: true,
        skipSessionRestore: true,
        keepPreviousLocalSession: true,
      });
    }

    const sinceSeq = options.sinceSeq !== undefined ? options.sinceSeq : 0;

    attachedMeta = match ?? { session: { session_id: sessionId } };
    attachedState = createAttachedState(attachedMeta, {
      sessionId,
      readOnly: Boolean(options.readOnly),
      sinceSeq,
    });
    attachedState.lastSeq = Math.max(sinceSeq, historyMaxSeq);
    nativeMirrorActive = useNative;
    initialHistoryMaxSeq = historyMaxSeq;
    mirrorRecords = new Map();
    for (const d of historyDeltas) {
      if (d && typeof d.seq === "number" && d.seq > sinceSeq) {
        mirrorRecords.set(d.seq, { delta: d, casOutput: null });
      }
    }
    reconnectAttempts = 0;

    if (useNative) {
      await flushNativeMirror(ctx);
      notify(
        ctx,
        `Attached natively to ${sessionId} (${attachedState.hostId === "unassigned" ? "pool" : attachedState.hostId}${attachedState.readOnly ? ", read-only" : ""}) — /vakhta detach to return`,
        "info",
      );
    } else {
      syncUI(ctx);
      postTranscript(
        `[vakhta] attached to ${sessionId} (${attachedState.hostId === "unassigned" ? "pool" : attachedState.hostId}${attachedState.pinnedHostId ? " pinned" : ""}, ${attachedState.readOnly ? "read-only" : "steer mode"}). Use /vakhta detach to return to local omp.`,
        { event: "attached", sessionId, readOnly: attachedState.readOnly },
      );
      notify(
        ctx,
        `Attached to ${sessionId}${attachedState.readOnly ? " (read-only)" : ""}`,
        "info",
      );
    }

    // Stream from `sinceSeq` (default 0) so all historical CAS artifacts hydrate into
    // the native session mirror and live events continue seamlessly afterward.
    startStream(sessionId, sinceSeq, ctx);
  };

  const pickSessionInteractive = async (ctx, title) => {
    const entries = await refreshSessionsCache();
    if (entries.length === 0) {
      postTranscript(
        "No vakhta sessions exist yet. Run `/vakhta new <prompt>` to start one.",
      );
      return null;
    }
    if (!ctx?.hasUI || typeof ctx.ui.select !== "function") {
      postTranscript(
        formatSessionsSummary(entries, attachedState?.sessionId ?? null),
      );
      return null;
    }
    const labelToId = new Map();
    const items = entries.map((entry) => {
      const label = formatSessionRow(entry, attachedState?.sessionId ?? null);
      labelToId.set(label, entry.session.session_id);
      return label;
    });
    const chosen = await ctx.ui.select(title, items);
    if (!chosen) return null;
    return labelToId.get(chosen) ?? chosen.trim().split(/\s+/)[0];
  };

  const handleAttachArgs = async (tokens, ctx) => {
    let readOnly = false;
    let sinceSeq;
    let sessionId = null;

    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (tok === "--ro" || tok === "--read-only") {
        readOnly = true;
      } else if (tok === "--all") {
        sinceSeq = 0;
      } else if (tok === "--since" || tok === "--since-seq") {
        const rawVal = tokens[++i];
        const parsed = Number.parseInt(rawVal, 10);
        if (!Number.isFinite(parsed) || parsed < 0) {
          throw new Error(`Invalid --since value: ${rawVal ?? ""}`);
        }
        sinceSeq = parsed;
      } else if (!tok.startsWith("-") && !sessionId) {
        sessionId = tok;
      } else {
        throw new Error(`Unknown attach option: ${tok}`);
      }
    }

    if (!sessionId) {
      sessionId = await pickSessionInteractive(
        ctx,
        "Select a vakhta session to attach",
      );
      if (!sessionId) return;
    }

    await attachToSession(sessionId, { readOnly, sinceSeq }, ctx);
  };

  const handleVakhtaCommand = async (rawArgs, ctx) => {
    currentCtx = ctx;
    if (canUseNativeMirror(ctx)) commandCtx = ctx;
    const tokens = tokenizeArgs(rawArgs);
    const sub = tokens[0] ?? "";
    const rest = tokens.slice(1);

    try {
      if (!sub) {
        if (ctx?.hasUI && typeof ctx.ui.select === "function") {
          const picked = await pickSessionInteractive(
            ctx,
            "Vakhta sessions (select to attach)",
          );
          if (picked) {
            await attachToSession(picked, {}, ctx);
          }
          return;
        }
        const entries = await refreshSessionsCache();
        postTranscript(
          formatSessionsSummary(entries, attachedState?.sessionId ?? null),
        );
        return;
      }

      switch (sub) {
        case "help":
        case "-h":
        case "--help":
          postTranscript(HELP_TEXT);
          return;

        case "sessions":
        case "ls": {
          const entries = await refreshSessionsCache();
          postTranscript(
            formatSessionsSummary(entries, attachedState?.sessionId ?? null),
          );
          return;
        }

        case "attach":
        case "switch":
          await handleAttachArgs(rest, ctx);
          return;

        case "detach": {
          const prev = await detach(ctx);
          if (!prev) {
            notify(
              ctx,
              "Not currently attached to any vakhta session.",
              "info",
            );
          }
          return;
        }

        case "status": {
          const { env, envFile, loadedFromFile } = resolveVakhtaEnv(
            cliOptions.env ?? process.env,
            { envFile: cliOptions.envFile, homeDir: cliOptions.homeDir },
          );
          const lines = [
            `Vakhta server: ${env.VAKHTA_SERVER_URL || "http://127.0.0.1:8080"}${loadedFromFile ? ` (from ${envFile})` : ""}`,
            attachedState
              ? `Attached: ${attachedState.sessionId} (host=${attachedState.hostId}${attachedState.pinnedHostId ? " pinned" : ""}, epoch=${attachedState.epoch}, seq=${attachedState.lastSeq}, mode=${attachedState.readOnly ? "read-only" : "steer"}, view=${nativeMirrorActive ? "native" : "cards"}, connected=${attachedState.connected})`
              : "Attached: none (local omp mode)",
          ];
          postTranscript(lines.join("\n"));
          return;
        }

        case "runners": {
          const runners = await listRunners(cliOptions);
          postTranscript(formatRunnersSummary(runners));
          return;
        }

        case "new": {
          const params = { pin: false };
          let autoAttach = true;
          const promptParts = [];
          for (let i = 0; i < rest.length; i += 1) {
            const tok = rest[i];
            if (tok === "--host") params.host = rest[++i];
            else if (tok === "--pin") params.pin = true;
            else if (tok === "--group") params.group = rest[++i];
            else if (tok === "--facet") params.facet = rest[++i];
            else if (tok === "--id") params.id = rest[++i];
            else if (tok === "--no-attach") autoAttach = false;
            else promptParts.push(tok);
          }
          if (promptParts.length > 0) params.prompt = promptParts.join(" ");
          const created = await createSession(params, cliOptions);
          const createdId = created?.session?.session_id;
          if (!createdId) {
            throw new Error("vakhta new response did not include session_id");
          }
          if (autoAttach) {
            await attachToSession(createdId, { sinceSeq: 0 }, ctx);
          } else {
            postTranscript(`[vakhta] created session ${createdId}`);
          }
          return;
        }

        case "steer": {
          let targetId = attachedState?.sessionId ?? null;
          let promptTokens = rest;
          if (rest.length >= 2 && (rest[0].startsWith("sess-") || !targetId)) {
            targetId = rest[0];
            promptTokens = rest.slice(1);
          } else if (
            rest.length >= 2 &&
            cachedSessions.some((e) => e?.session?.session_id === rest[0])
          ) {
            targetId = rest[0];
            promptTokens = rest.slice(1);
          }
          const prompt = promptTokens.join(" ").trim();
          if (!targetId || !prompt) {
            throw new Error("Usage: /vakhta steer [session-id] <prompt>");
          }
          await steerSession(
            targetId,
            prompt,
            { by: defaultOperatorName() },
            cliOptions,
          );
          if (attachedState?.sessionId === targetId) {
            attachedState.pendingPrompt = prompt;
            syncUI(ctx);
          } else {
            postTranscript(`[vakhta] steered ${targetId}: ${prompt}`);
          }
          return;
        }

        case "pin": {
          let targetId = attachedState?.sessionId ?? null;
          let host = null;
          let force = false;
          const positional = [];
          for (const tok of rest) {
            if (tok === "--force") force = true;
            else positional.push(tok);
          }
          if (positional.length === 1 && targetId) {
            host = positional[0];
          } else if (positional.length >= 2) {
            targetId = positional[0];
            host = positional[1];
          }
          if (!targetId || !host) {
            throw new Error("Usage: /vakhta pin [session-id] <host> [--force]");
          }
          await pinSession(targetId, host, { force }, cliOptions);
          if (attachedState?.sessionId === targetId) {
            attachedState.pinnedHostId = host;
            syncUI(ctx);
          }
          notify(
            ctx,
            `Pinned ${targetId} to ${host}${force ? " (forced)" : ""}`,
            "info",
          );
          return;
        }

        case "unpin": {
          const targetId = rest[0] || attachedState?.sessionId;
          if (!targetId) throw new Error("Usage: /vakhta unpin [session-id]");
          await unpinSession(targetId, cliOptions);
          if (attachedState?.sessionId === targetId) {
            attachedState.pinnedHostId = null;
            syncUI(ctx);
          }
          notify(ctx, `Unpinned ${targetId}`, "info");
          return;
        }

        case "rm": {
          if (rest.length === 0)
            throw new Error("Usage: /vakhta rm <session-id...>");
          await removeSessions(rest, cliOptions);
          if (attachedState && rest.includes(attachedState.sessionId)) {
            await detach(ctx, { silent: true });
          }
          notify(ctx, `Removed ${rest.join(", ")}`, "info");
          return;
        }

        case "watch-url": {
          let sessionId = rest[0] || attachedState?.sessionId || undefined;
          let ttl;
          for (let i = 0; i < rest.length; i += 1) {
            if (rest[i] === "--ttl") {
              ttl = Number.parseInt(rest[++i], 10);
            } else if (!rest[i].startsWith("-")) {
              sessionId = rest[i];
            }
          }
          const res = await mintWatchUrl({ sessionId, ttl }, cliOptions);
          postTranscript(
            `[vakhta] watch-url:\n${res?.url || JSON.stringify(res)}`,
          );
          return;
        }

        case "tab-requests": {
          const output = await runTabRequests(rest, cliOptions);
          postTranscript(output || "No tab requests.");
          return;
        }

        default: {
          if (
            sub.startsWith("sess-") ||
            cachedSessions.some((e) => e?.session?.session_id === sub)
          ) {
            await handleAttachArgs(tokens, ctx);
            return;
          }
          throw new Error(
            `Unknown /vakhta subcommand '${sub}'. Run /vakhta help.`,
          );
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      notify(ctx, msg, "error");
      if (!nativeMirrorActive) {
        postTranscript(`[vakhta error] ${msg}`, { event: "error" });
      }
    }
  };

  pi.registerCommand("vakhta", {
    description: "Attach to, drive, switch, and manage vakhta sessions",
    getArgumentCompletions: (prefix) => {
      const trimmed = prefix.trimStart();
      if (!trimmed.includes(" ")) {
        const matches = SUBCOMMANDS.filter((s) => s.startsWith(trimmed));
        return matches.length > 0
          ? matches.map((value) => ({ value, label: value }))
          : null;
      }
      const parts = trimmed.split(/\s+/);
      const sub = parts[0];
      if (
        [
          "attach",
          "switch",
          "steer",
          "pin",
          "unpin",
          "rm",
          "watch-url",
        ].includes(sub)
      ) {
        const idPrefix = parts[1] ?? "";
        const ids = cachedSessions
          .map((e) => e?.session?.session_id)
          .filter((id) => typeof id === "string" && id.startsWith(idPrefix));
        return ids.length > 0
          ? ids.map((id) => ({ value: `${sub} ${id}`, label: id }))
          : null;
      }
      return null;
    },
    handler: handleVakhtaCommand,
  });

  pi.registerCommand("vattach", {
    description: "Shorthand for /vakhta attach [session-id] [--ro]",
    handler: (args, ctx) =>
      handleVakhtaCommand(args.trim() ? `attach ${args}` : "attach", ctx),
  });

  pi.registerCommand("vdetach", {
    description: "Shorthand for /vakhta detach",
    handler: (_args, ctx) => handleVakhtaCommand("detach", ctx),
  });

  pi.registerTool({
    name: "vakhta",
    label: "Vakhta",
    description:
      "Inspect and control remote vakhta agent sessions. Actions: sessions, runners, status, tail (recent session deltas), new, steer, pin, unpin, rm.",
    promptSnippet:
      "List, inspect, create, and steer remote vakhta agent sessions",
    parameters: buildToolParameters(pi),
    async execute(_toolCallId, params, signal) {
      const opts = { ...cliOptions, signal };
      switch (params.action) {
        case "sessions": {
          const entries = await listSessions(opts);
          cachedSessions = entries;
          return {
            content: [
              {
                type: "text",
                text: formatSessionsSummary(
                  entries,
                  attachedState?.sessionId ?? null,
                ),
              },
            ],
            details: { count: entries.length },
          };
        }
        case "runners": {
          const runners = await listRunners(opts);
          return {
            content: [{ type: "text", text: formatRunnersSummary(runners) }],
            details: { count: runners.length },
          };
        }
        case "status": {
          const text = attachedState
            ? `Attached to ${attachedState.sessionId} (host=${attachedState.hostId}, epoch=${attachedState.epoch}, seq=${attachedState.lastSeq}, readOnly=${attachedState.readOnly})`
            : "Not attached to any vakhta session.";
          return {
            content: [{ type: "text", text }],
            details: { attached: attachedState?.sessionId ?? null },
          };
        }
        case "tail": {
          const targetId = params.session_id || attachedState?.sessionId;
          if (!targetId) throw new Error("vakhta tail requires session_id");
          const entries = await listSessions(opts);
          const match = entries.find(
            (e) => e?.session?.session_id === targetId,
          );
          if (!match) throw new Error(`Session not found: ${targetId}`);
          const limit = params.limit ?? 10;
          const deltas = Array.isArray(match.session?.deltas)
            ? match.session.deltas.slice(-limit)
            : [];
          const formatted = deltas
            .map((d) => formatDeltaCard(targetId, d, null).content)
            .join("\n\n");
          return {
            content: [
              {
                type: "text",
                text: formatted || `No deltas recorded for ${targetId}.`,
              },
            ],
            details: { sessionId: targetId, count: deltas.length },
          };
        }
        case "new": {
          const created = await createSession(
            {
              host: params.host,
              pin: params.pin,
              group: params.group,
              facet: params.facet,
              prompt: params.prompt,
            },
            opts,
          );
          const id = created?.session?.session_id ?? "unknown";
          return {
            content: [{ type: "text", text: `Created vakhta session ${id}` }],
            details: { sessionId: id },
          };
        }
        case "steer": {
          const targetId = params.session_id || attachedState?.sessionId;
          if (!targetId) throw new Error("vakhta steer requires session_id");
          if (!params.prompt) throw new Error("vakhta steer requires prompt");
          const out = await steerSession(
            targetId,
            params.prompt,
            { by: defaultOperatorName() },
            opts,
          );
          return {
            content: [{ type: "text", text: out || `Steered ${targetId}` }],
            details: { sessionId: targetId },
          };
        }
        case "pin": {
          const targetId = params.session_id || attachedState?.sessionId;
          if (!targetId || !params.host)
            throw new Error("vakhta pin requires session_id and host");
          await pinSession(
            targetId,
            params.host,
            { force: params.force },
            opts,
          );
          return {
            content: [
              { type: "text", text: `Pinned ${targetId} to ${params.host}` },
            ],
            details: { sessionId: targetId, host: params.host },
          };
        }
        case "unpin": {
          const targetId = params.session_id || attachedState?.sessionId;
          if (!targetId) throw new Error("vakhta unpin requires session_id");
          await unpinSession(targetId, opts);
          return {
            content: [{ type: "text", text: `Unpinned ${targetId}` }],
            details: { sessionId: targetId },
          };
        }
        case "rm": {
          if (!params.session_id)
            throw new Error("vakhta rm requires session_id");
          await removeSessions([params.session_id], opts);
          return {
            content: [{ type: "text", text: `Removed ${params.session_id}` }],
            details: { sessionId: params.session_id },
          };
        }
        default:
          throw new Error(`Unsupported vakhta action: ${params.action}`);
      }
    },
  });

  pi.on("input", async (event, ctx) => {
    currentCtx = ctx;
    if (!attachedState) return undefined;
    if (event.source === "extension") return undefined;

    const text = String(event.text ?? "");
    const trimmed = text.trim();
    if (!trimmed) return undefined;

    // Keep slash commands local so /vakhta detach, /vakhta switch, /quit, etc. always work.
    if (trimmed.startsWith("/")) return undefined;

    if (attachedState.readOnly) {
      notify(
        ctx,
        `Attached read-only to ${attachedState.sessionId}. Run /vakhta attach ${attachedState.sessionId} for write mode or /vakhta detach.`,
        "warning",
      );
      return { handled: true };
    }

    const targetId = attachedState.sessionId;
    attachedState.pendingPrompt = trimmed;
    if (!attachedState.activityStartedAt) {
      attachedState.activityStartedAt = Date.now();
    }
    syncUI(ctx);

    try {
      await steerSession(
        targetId,
        trimmed,
        { by: defaultOperatorName() },
        cliOptions,
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      attachedState.pendingPrompt = null;
      attachedState.activityStartedAt = null;
      attachedState.lastError = msg;
      syncUI(ctx);
      notify(ctx, msg, "error");
    }
    return { handled: true };
  });

  pi.on("context", (event) => {
    if (!Array.isArray(event?.messages)) return undefined;
    const hasVakhta = event.messages.some(
      (msg) =>
        msg?.role === "custom" && msg?.customType === CUSTOM_MESSAGE_TYPE,
    );
    if (!hasVakhta) return undefined;
    return {
      messages: event.messages.filter(
        (msg) =>
          !(msg?.role === "custom" && msg?.customType === CUSTOM_MESSAGE_TYPE),
      ),
    };
  });

  pi.on("session_start", (_event, ctx) => {
    currentCtx = ctx;
    syncUI(ctx);
  });

  pi.on("session_switch", (_event, ctx) => {
    currentCtx = ctx;
    if (internalSwitchDepth > 0) return;
    // User manually switched sessions (e.g. /resume or /new): detach without overriding
    // their chosen destination session.
    void detach(ctx, { silent: true, skipSessionRestore: true });
  });

  pi.on("session_shutdown", (_event, ctx) => {
    void detach(ctx, { silent: true, skipSessionRestore: true });
  });
}
