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
import {
  applyStreamEvent,
  createAttachedState,
  formatDeltaCard,
  formatRunnersSummary,
  formatSessionRow,
  formatSessionsSummary,
  renderStatusText,
  renderWidgetLines,
} from "./stream-state.mjs";

export const STATUS_KEY = "vakhta";
export const WIDGET_KEY = "vakhta-live";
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

const DEFAULT_CATCHUP_DELTAS = 8;
const MAX_RECONNECT_ATTEMPTS = 5;

const HELP_TEXT = [
  "vakhta omp plugin commands:",
  "  /vakhta                       Pick or list vakhta sessions",
  "  /vakhta sessions              List all vakhta sessions",
  "  /vakhta attach [id] [--ro] [--all] [--since <seq>]",
  "                                Attach omp to a session (or open picker if id omitted)",
  "  /vakhta switch [id] [--ro]    Detach current session and attach another",
  "  /vakhta detach                Detach and return omp prompt to local agent",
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

export default function vakhtaExtension(pi, testOptions = {}) {
  const cliOptions = {
    bin: testOptions.bin,
    env: testOptions.env,
    envFile: testOptions.envFile,
    homeDir: testOptions.homeDir,
    timeoutMs: testOptions.timeoutMs,
  };
  const reconnectBaseDelayMs = testOptions.reconnectBaseDelayMs ?? 1500;

  let currentCtx = null;
  let attachedState = null;
  let attachHandle = null;
  let reconnectTimer = null;
  let reconnectAttempts = 0;
  let cachedSessions = [];

  const syncUI = (ctx = currentCtx) => {
    if (!ctx?.hasUI) return;
    ctx.ui.setStatus(STATUS_KEY, renderStatusText(attachedState));
    if (attachedState) {
      ctx.ui.setWidget(WIDGET_KEY, renderWidgetLines(attachedState), {
        placement: "aboveEditor",
      });
    } else {
      ctx.ui.setWidget(WIDGET_KEY, undefined);
    }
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

  const clearReconnectTimer = () => {
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
  };

  const stopStream = () => {
    clearReconnectTimer();
    if (attachHandle) {
      const handle = attachHandle;
      attachHandle = null;
      handle.stop();
    }
  };

  const detach = (ctx = currentCtx, options = {}) => {
    const previousId = attachedState?.sessionId ?? null;
    stopStream();
    attachedState = null;
    reconnectAttempts = 0;
    syncUI(ctx);
    if (previousId && !options.silent) {
      postTranscript(
        `[vakhta] detached from ${previousId}. Prompt restored to local omp agent.`,
        {
          event: "detached",
          sessionId: previousId,
        },
      );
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
        const { widgetChanged, statusChanged, card } = applyStreamEvent(
          attachedState,
          evt,
        );
        if (card) {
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
    let entries = [];
    try {
      entries = await refreshSessionsCache();
    } catch {
      // Allow attaching directly by ID even if listing fails (e.g. scoped guest token).
    }

    const match = entries.find((e) => e?.session?.session_id === sessionId);
    const nextSeq = match?.session?.next_seq ?? 1;
    let sinceSeq = options.sinceSeq;
    if (sinceSeq === undefined) {
      sinceSeq = options.all
        ? 0
        : Math.max(0, nextSeq - 1 - DEFAULT_CATCHUP_DELTAS);
    }

    if (attachedState) {
      detach(ctx, { silent: true });
    }

    attachedState = createAttachedState(
      match ?? { session: { session_id: sessionId } },
      {
        sessionId,
        readOnly: Boolean(options.readOnly),
        sinceSeq,
      },
    );
    reconnectAttempts = 0;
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
    let all = false;
    let sinceSeq;
    let sessionId = null;

    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (tok === "--ro" || tok === "--read-only") {
        readOnly = true;
      } else if (tok === "--all") {
        all = true;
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

    await attachToSession(sessionId, { readOnly, all, sinceSeq }, ctx);
  };

  const handleVakhtaCommand = async (rawArgs, ctx) => {
    currentCtx = ctx;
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
          const prev = detach(ctx);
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
              ? `Attached: ${attachedState.sessionId} (host=${attachedState.hostId}${attachedState.pinnedHostId ? " pinned" : ""}, epoch=${attachedState.epoch}, seq=${attachedState.lastSeq}, mode=${attachedState.readOnly ? "read-only" : "steer"}, connected=${attachedState.connected})`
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
            await attachToSession(createdId, { all: true }, ctx);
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
          postTranscript(
            `[vakhta] pinned ${targetId} to ${host}${force ? " (forced)" : ""}`,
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
          postTranscript(`[vakhta] unpinned ${targetId}`);
          return;
        }

        case "rm": {
          if (rest.length === 0)
            throw new Error("Usage: /vakhta rm <session-id...>");
          await removeSessions(rest, cliOptions);
          if (attachedState && rest.includes(attachedState.sessionId)) {
            detach(ctx, { silent: true });
          }
          postTranscript(`[vakhta] removed ${rest.join(", ")}`);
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
          // Treat `/vakhta <sess-id>` as a convenient shorthand for `/vakhta attach <sess-id>`.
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
      postTranscript(`[vakhta error] ${msg}`, { event: "error" });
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
      attachedState.lastError = msg;
      syncUI(ctx);
      notify(ctx, msg, "error");
      postTranscript(`[vakhta error] steer ${targetId} failed: ${msg}`, {
        event: "error",
      });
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
    detach(ctx, { silent: true });
    currentCtx = ctx;
  });

  pi.on("session_shutdown", (_event, ctx) => {
    detach(ctx, { silent: true });
  });
}
