import { existsSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir, hostname, userInfo } from "node:os";
import { join, resolve as resolvePath } from "node:path";
import {
  createSession,
  driverAcquire,
  driverCheckpoint,
  driverHeartbeat,
  driverRelease,
  listRunners,
  listSessions,
  mintWatchUrl,
  pinSession,
  removeSessions,
  runTabRequests,
  spawnAttachStream,
  spawnLlmShim,
  spawnMcpBridge,
  steerSession,
  unpinSession,
  updateSessionTags,
} from "./client.mjs";
import {
  buildProviderConfig,
  buildRemoteMcpToolDef,
  buildUnifiedVakhtaProviderConfig,
  extractLastAssistantSummary,
  hydrateBlobsFromCas,
  rewriteRoutesForSession,
  selectModelFromProviderConfig,
  selectPreferredOmpModel,
  uploadBlobsToCas,
  writeDriverCheckpointFile,
} from "./driver.mjs";
import { resolveDefaultToolsLocality, resolveVakhtaEnv } from "./env.mjs";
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
  "tools",
  "new",
  "steer",
  "status",
  "runners",
  "pin",
  "unpin",
  "tag",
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
  "  /vakhta attach [id] [--tools remote|local] [--force] [--ro] [--since <seq>]",
  "                                Drive a session natively in omp (or --ro to observe)",
  "  /vakhta switch [id] [...]     Switch native view/driver to another vakhta session",
  "  /vakhta detach                Checkpoint, release driver lease, and restore local omp",
  "  /vakhta tools <remote|local>  Switch active tool execution locality while driving",
  "  /vakhta new [--host <h>] [--pin] [--group <g>] [--facet <f>] [--tag <t>...] [--no-attach] [prompt...]",
  "                                Create a new vakhta session and attach immediately",
  "  /vakhta tag [id] [--add <t>...] [--remove <t>...] [--set <a,b>]",
  "                                Update session tags (applies default tag-based sharing rules)",
  "  /vakhta steer [id] <prompt>   Send a one-shot steering prompt",
  "  /vakhta status                Show attached session, driver lease, and server info",
  "  /vakhta runners               List registered vakhta runners",
  "  /vakhta pin [id] <host> [--force]   Pin a session to a runner host",
  "  /vakhta unpin [id]            Remove host pin from a session",
  "  /vakhta rm <id...>            Remove one or more sessions",
  "  /vakhta watch-url [id]        Mint an ephemeral browser tabnet watch URL",
  "  /vakhta tab-requests [...]    Manage public tabnet access requests",
  "",
  "Shortcuts: /vattach [id], /vdetach",
  "In write mode, omp acquires the exclusive driver lease, binds LLM calls to the session,",
  "and runs tools on the remote host over mTLS (--tools=remote) or locally (--tools=local).",
  "Slash commands (/...) remain local so you can /vakhta detach or /vakhta tools anytime.",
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
          Type.Literal("tag"),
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
      add_tags: Type.Optional(
        Type.Array(Type.String(), {
          description: "Tags to add for tag action",
        }),
      ),
      remove_tags: Type.Optional(
        Type.Array(Type.String(), {
          description: "Tags to remove for tag action",
        }),
      ),
      set_tags: Type.Optional(
        Type.Array(Type.String(), {
          description:
            "Replace session tags with this exact list for tag action",
        }),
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
          "tag",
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
      add_tags: { type: "array", items: { type: "string" } },
      remove_tags: { type: "array", items: { type: "string" } },
      set_tags: { type: "array", items: { type: "string" } },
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

export function isDriverLeaseConflictError(err) {
  const raw = err instanceof Error ? err.message : String(err ?? "");
  // Strip `vakhta <args...> failed: ` prefix so CLI flags like `--epoch 2`
  // never falsely trigger lease-loss detachment on transient network errors.
  const failedIdx = raw.indexOf("failed:");
  const detail =
    failedIdx >= 0 ? raw.slice(failedIdx + "failed:".length).trim() : raw;
  if (!detail) return false;
  if (/\bHTTP\s+409\b|\bstatus\s*[:=]?\s*409\b|\b409\b/i.test(detail)) {
    return true;
  }
  return /\b(lease\s+(?:expired|lost|stolen|not\s+found|conflict|mismatch)|stale\s+epoch|epoch\s+mismatch|already\s+driven\s+by|not\s+the\s+active\s+driver|driver\s+conflict|conflict)\b/i.test(
    detail,
  );
}

export default async function vakhtaExtension(pi, testOptions = {}) {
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
  const driverHeartbeatIntervalMs =
    testOptions.driverHeartbeatIntervalMs ?? 15_000;
  const driverLeaseTtlSecs = testOptions.driverLeaseTtlSecs ?? 30;
  const blobSyncOptions = {
    homeDir: testOptions.homeDir,
    blobsDir: testOptions.blobsDir,
    cliOptions,
  };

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

  // Exclusive driver takeover state (active in native write mode)
  let driverState = null;

  // Ambient unattached LLM shim so `vakhta/<models>` are populated at omp startup
  // (before `enabledModels: ["vakhta/*"]` resolution) and remain available when detached.
  let ambientShimHandle = null;
  let ambientProviderConfig = null;

  // Reuse the warm HTTP/2 mTLS RPC pipe on the running `vakhta llm-shim`
  // whenever available so session creation, driver lease ops, checkpoints,
  // and remote MCP calls skip cold Rust process + TLS 1.3 handshakes.
  const activeCliOptions = (extra = {}, drvOverride = null) => {
    const rpc =
      ambientShimHandle?.rpc ??
      drvOverride?.shimHandle?.rpc ??
      driverState?.shimHandle?.rpc ??
      null;
    return rpc ? { ...cliOptions, ...extra, rpc } : { ...cliOptions, ...extra };
  };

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

  const scheduleDriverCheckpoint = (drv, ctx = currentCtx, delayMs = 0) => {
    if (!drv) return;
    if (drv.checkpointTimer) {
      if (delayMs > 0) return;
      clearTimeout(drv.checkpointTimer);
      drv.checkpointTimer = null;
    }
    const run = () => {
      drv.checkpointTimer = null;
      if (driverState !== drv) return;
      if (drv.checkpointInFlight) {
        drv.checkpointDirty = true;
        return;
      }
      drv.checkpointDirty = false;
      drv.checkpointInFlight = syncDriverCheckpointFromState(
        drv,
        ctx || currentCtx,
      )
        .catch(() => {})
        .finally(() => {
          drv.checkpointInFlight = null;
          if (driverState === drv && drv.checkpointDirty) {
            drv.checkpointDirty = false;
            scheduleDriverCheckpoint(drv, currentCtx, 0);
          }
        });
    };
    if (delayMs > 0) {
      drv.checkpointTimer = setTimeout(run, delayMs);
      drv.checkpointTimer.unref?.();
    } else {
      run();
    }
  };

  const syncDriverCheckpoint = async (ctx = currentCtx) => {
    const drv = driverState;
    if (!drv) return false;
    if (drv.checkpointTimer) {
      clearTimeout(drv.checkpointTimer);
      drv.checkpointTimer = null;
    }
    if (drv.checkpointInFlight) {
      try {
        await drv.checkpointInFlight;
      } catch {
        // Ignore prior background checkpoint failure; retry below.
      }
    }
    return syncDriverCheckpointFromState(drv, ctx);
  };

  const connectRemoteMcpTools = async (
    sessionId,
    initialHostId,
    onClose,
    drvOverride = null,
  ) => {
    const mcpBridge = spawnMcpBridge(
      sessionId,
      activeCliOptions({ onClose }, drvOverride),
    );
    try {
      const initResp = await mcpBridge.request("initialize", {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "vakhta-omp", version: "0.1.0" },
      });
      let resolvedHostId = initialHostId;
      const mcpServerName = initResp?.result?.serverInfo?.name;
      if (
        (!resolvedHostId || resolvedHostId === "unassigned") &&
        typeof mcpServerName === "string" &&
        mcpServerName.startsWith("vakhta-runner-mcp-")
      ) {
        const parsedHost = mcpServerName.slice("vakhta-runner-mcp-".length);
        if (parsedHost) resolvedHostId = parsedHost;
      }
      mcpBridge.notify("notifications/initialized", {});
      const listResp = await mcpBridge.request("tools/list", {});
      if (listResp?.error) {
        throw new Error(
          listResp.error.message || "remote MCP tools/list returned error",
        );
      }
      const tools = Array.isArray(listResp?.result?.tools)
        ? listResp.result.tools
        : [];
      return { mcpBridge, tools, resolvedHostId };
    } catch (err) {
      try {
        mcpBridge.stop();
      } catch {
        // Ignore bridge cleanup errors.
      }
      throw err;
    }
  };

  const ensureRemoteMcpTools = async (
    drv,
    ctx = currentCtx,
    prefetchedPromise = null,
  ) => {
    if (!drv) return [];
    if (drv.mcpBridge && drv.remoteToolNames.length > 0) {
      return drv.remoteToolNames;
    }
    let connected;
    if (prefetchedPromise) {
      connected = await prefetchedPromise;
      drv.mcpBridge = connected.mcpBridge;
    } else if (!drv.mcpBridge) {
      connected = await connectRemoteMcpTools(
        drv.sessionId,
        drv.hostId,
        ({ stderr }) => {
          if (driverState === drv && drv.toolLocality === "remote") {
            notify(
              currentCtx,
              `vakhta MCP bridge for ${drv.sessionId} closed${stderr ? `: ${stderr}` : ""}`,
              "warning",
            );
          }
        },
        drv,
      );
      drv.mcpBridge = connected.mcpBridge;
    } else {
      const initResp = await drv.mcpBridge.request("initialize", {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "vakhta-omp", version: "0.1.0" },
      });
      let resolvedHostId = drv.hostId;
      const mcpServerName = initResp?.result?.serverInfo?.name;
      if (
        resolvedHostId === "unassigned" &&
        typeof mcpServerName === "string" &&
        mcpServerName.startsWith("vakhta-runner-mcp-")
      ) {
        const parsedHost = mcpServerName.slice("vakhta-runner-mcp-".length);
        if (parsedHost) resolvedHostId = parsedHost;
      }
      drv.mcpBridge.notify("notifications/initialized", {});
      const listResp = await drv.mcpBridge.request("tools/list", {});
      if (listResp?.error) {
        throw new Error(
          listResp.error.message || "remote MCP tools/list returned error",
        );
      }
      connected = {
        mcpBridge: drv.mcpBridge,
        tools: Array.isArray(listResp?.result?.tools)
          ? listResp.result.tools
          : [],
        resolvedHostId,
      };
    }

    if (
      drv.hostId === "unassigned" &&
      connected.resolvedHostId &&
      connected.resolvedHostId !== "unassigned"
    ) {
      drv.hostId = connected.resolvedHostId;
      if (attachedState && attachedState.sessionId === drv.sessionId) {
        attachedState.hostId = connected.resolvedHostId;
      }
    }
    const tools = connected.tools;

    const existingActive =
      typeof pi.getActiveTools === "function" ? pi.getActiveTools() : [];
    if (!drv.savedLocalTools) {
      drv.savedLocalTools = existingActive.filter(
        (name) => !drv.remoteToolNames.includes(name),
      );
    }
    const localSet = new Set(drv.savedLocalTools);

    const registeredNames = [];
    for (const tool of tools) {
      if (!tool?.name) continue;
      const localName = localSet.has(tool.name)
        ? `remote_${tool.name}`
        : tool.name;
      pi.registerTool(
        buildRemoteMcpToolDef(tool, drv.hostId, drv.mcpBridge, {
          ...blobSyncOptions,
          localName,
        }),
      );
      registeredNames.push(localName);
    }
    drv.remoteToolNames = registeredNames;
    return registeredNames;
  };

  const applyDriverToolLocality = async (
    drv,
    locality,
    ctx = currentCtx,
    prefetchedMcpPromise = null,
  ) => {
    if (!drv) return;
    if (locality === "remote") {
      try {
        const remoteNames = await ensureRemoteMcpTools(
          drv,
          ctx,
          prefetchedMcpPromise,
        );
        if (remoteNames.length > 0 && typeof pi.setActiveTools === "function") {
          const next = Array.from(new Set([...remoteNames, "vakhta"]));
          await pi.setActiveTools(next);
        }
        drv.toolLocality = "remote";
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        notify(
          ctx,
          `Remote MCP tools unavailable for ${drv.sessionId} (${msg}); keeping local tools.`,
          "warning",
        );
        drv.toolLocality = "local";
      }
    } else {
      if (prefetchedMcpPromise) {
        void prefetchedMcpPromise
          .then((res) => res?.mcpBridge?.stop?.())
          .catch(() => {});
      }
      if (
        Array.isArray(drv.savedLocalTools) &&
        typeof pi.setActiveTools === "function"
      ) {
        await pi.setActiveTools(drv.savedLocalTools);
      }
      drv.toolLocality = "local";
    }
    if (attachedState && attachedState.sessionId === drv.sessionId) {
      attachedState.toolLocality = drv.toolLocality;
      syncUI(ctx);
    }
  };

  const teardownDriver = async (ctx = currentCtx, options = {}) => {
    const drv = driverState;
    if (!drv) return;
    driverState = null;

    if (drv.heartbeatTimer) {
      clearInterval(drv.heartbeatTimer);
      drv.heartbeatTimer = null;
    }
    if (drv.checkpointTimer) {
      clearTimeout(drv.checkpointTimer);
      drv.checkpointTimer = null;
    }
    if (drv.checkpointInFlight) {
      try {
        await drv.checkpointInFlight;
      } catch {
        // Ignore prior background checkpoint error before final upload.
      }
    }

    if (!options.leaseLost) {
      try {
        await syncDriverCheckpointFromState(drv, ctx);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        notify(ctx, `vakhta final checkpoint failed: ${msg}`, "warning");
      }
      try {
        await driverRelease(
          drv.sessionId,
          {
            driverId: drv.driverId,
            epoch: drv.epoch,
            resumeOnRunner: Boolean(options.shuttingDown && drv.turnInFlight),
          },
          activeCliOptions({}, drv),
        );
      } catch {
        // Lease may already have expired or been stolen.
      }
    }

    if (drv.mcpBridge) {
      try {
        drv.mcpBridge.stop();
      } catch {
        // Ignore teardown errors.
      }
    }
    if (drv.shimHandle) {
      try {
        drv.shimHandle.stop();
      } catch {
        // Ignore teardown errors.
      }
    }

    if (
      !options.shuttingDown &&
      Array.isArray(drv.savedLocalTools) &&
      typeof pi.setActiveTools === "function"
    ) {
      try {
        await pi.setActiveTools(drv.savedLocalTools);
      } catch {
        // Best-effort restore.
      }
    }

    if (
      !options.shuttingDown &&
      ambientProviderConfig &&
      typeof pi.registerProvider === "function"
    ) {
      try {
        pi.registerProvider("vakhta", ambientProviderConfig);
      } catch {
        // Best-effort restore of ambient vakhta provider.
      }
    } else if (
      !options.shuttingDown &&
      typeof pi.unregisterProvider === "function"
    ) {
      for (const providerName of drv.registeredProviders) {
        try {
          pi.unregisterProvider(providerName);
        } catch {
          // Best-effort unregister.
        }
      }
    }

    if (
      !options.shuttingDown &&
      drv.previousModel &&
      typeof pi.setModel === "function"
    ) {
      try {
        await pi.setModel(drv.previousModel);
      } catch {
        // Best-effort restore.
      }
    }
  };

  const syncDriverCheckpointFromState = async (drv, ctx = currentCtx) => {
    if (!drv?.switchConfirmed) return false;
    const activeFile = ctx?.sessionManager?.getSessionFile?.() || null;
    if (!drv.sessionFile && activeFile && drv.autoManaged) {
      drv.sessionFile = activeFile;
    }
    if (
      activeFile &&
      drv.sessionFile &&
      resolvePath(activeFile) !== resolvePath(drv.sessionFile)
    ) {
      // Never overwrite a remote session checkpoint with an unrelated local session file.
      return false;
    }
    const filePath = activeFile || drv.sessionFile;
    if (!filePath || !existsSync(filePath)) return false;
    const text = readFileSync(filePath, "utf8");
    if (!text.trim() || text === drv.lastCheckpointedText) return false;
    await uploadBlobsToCas(text, drv.uploadedBlobs, blobSyncOptions);
    const summary = extractLastAssistantSummary(text);
    const model = ctx?.model?.id || undefined;
    await driverCheckpoint(
      drv.sessionId,
      {
        driverId: drv.driverId,
        epoch: drv.epoch,
        checkpointFile: filePath,
        summary,
        model,
      },
      activeCliOptions({}, drv),
    );
    drv.lastCheckpointedText = text;
    return true;
  };

  const detach = async (ctx = currentCtx, options = {}) => {
    const previousId = attachedState?.sessionId ?? null;
    const wasNative = nativeMirrorActive;
    const restoreSessionFile = previousLocalSessionFile;
    const shouldRestoreSession = Boolean(
      wasNative && !options.skipSessionRestore && hasSavedPreviousSession,
    );

    if (driverState) {
      await teardownDriver(ctx, {
        leaseLost: Boolean(options.leaseLost),
        shuttingDown: Boolean(options.shuttingDown),
      });
    }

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
        // Keep reconnecting with capped exponential backoff so multi-minute
        // subway/tunnel blackouts and Wi-Fi->cellular handovers self-heal.
        reconnectAttempts += 1;
        attachedState.reconnecting = true;
        syncUI(ctx);
        const delay = Math.min(
          15_000,
          reconnectBaseDelayMs *
            Math.min(reconnectAttempts, MAX_RECONNECT_ATTEMPTS),
        );
        reconnectTimer = setTimeout(() => {
          if (!attachedState || attachedState.sessionId !== sessionId) return;
          startStream(sessionId, attachedState.lastSeq, ctx);
        }, delay);
        reconnectTimer.unref();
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
    if (!options.preserveCurrentSession) {
      try {
        entries = await refreshSessionsCache();
      } catch {
        // Allow attaching directly by ID even if listing fails (e.g. scoped guest token).
      }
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
    const preserveCurrent = Boolean(options.preserveCurrentSession);
    const useDriverTakeover =
      (useNative || preserveCurrent) && !options.readOnly && !options.steerOnly;

    if (useDriverTakeover) {
      const toolLocality = resolveDefaultToolsLocality(
        options.tools,
        cliOptions.env ?? process.env,
        { homeDir: cliOptions.homeDir },
      );
      const driverId = options.driverId || `omp-${hostname()}-${process.pid}`;
      const doAcquire = (forceFlag) =>
        driverAcquire(
          sessionId,
          {
            driverId,
            tools: toolLocality,
            ttlSecs: driverLeaseTtlSecs,
            drainTimeoutSecs: options.drainTimeoutSecs ?? 15,
            force: Boolean(forceFlag),
          },
          activeCliOptions(),
        );

      // Always acquire the driver lease BEFORE connecting remote MCP tools:
      // `driver_acquire` immediately claims a Pending session on an online
      // runner, whereas calling `vakhta mcp` before acquire hits the pending
      // claim queue and stalls for several seconds.
      let acq = options.preAcquired?.lease ? options.preAcquired : null;
      if (!acq) {
        try {
          acq = await doAcquire(options.force);
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const isConflict =
            msg.includes("409") || /already driven by/i.test(msg);
          const isForbidden =
            msg.includes("403") || /does not include privilege/i.test(msg);

          if (isForbidden) {
            notify(
              ctx,
              `No write/steer privilege on ${sessionId}; attaching read-only to replay history.`,
              "warning",
            );
            await attachToSession(
              sessionId,
              { ...options, readOnly: true },
              ctx,
            );
            return;
          }

          if (isConflict && !options.force) {
            const holderMatch = msg.match(/already driven by\s+([^\s("']+)/i);
            const holder = holderMatch ? holderMatch[1] : "another driver";
            if (ctx?.hasUI && typeof ctx.ui.select === "function") {
              const kickOption = `Take over driver lease (kick ${holder})`;
              const roOption =
                "Attach read-only (replay history without taking lease)";
              const cancelOption = "Cancel";
              const choice = await ctx.ui.select(
                `${sessionId} is currently driven by ${holder}`,
                [kickOption, roOption, cancelOption],
              );
              if (choice === kickOption) {
                acq = await doAcquire(true);
              } else if (choice === roOption) {
                await attachToSession(
                  sessionId,
                  { ...options, readOnly: true },
                  ctx,
                );
                return;
              } else {
                return;
              }
            } else {
              throw new Error(
                `${msg} — retry with /vakhta attach ${sessionId} --force to take over, or --ro to view history read-only.`,
              );
            }
          } else {
            throw err;
          }
        }
      }

      const sessionObj = acq?.session ??
        match?.session ?? { session_id: sessionId };
      const canonicalSessionId = sessionObj.session_id || sessionId;
      const canonicalMatch =
        match ??
        entries.find((e) => e?.session?.session_id === canonicalSessionId);
      const effectiveHistoryDeltas =
        historyDeltas.length > 0
          ? historyDeltas
          : Array.isArray(canonicalMatch?.session?.deltas)
            ? canonicalMatch.session.deltas
            : Array.isArray(sessionObj.deltas)
              ? sessionObj.deltas
              : [];
      const effectiveHistoryMaxSeq = effectiveHistoryDeltas.reduce(
        (max, d) => Math.max(max, Number(d?.seq ?? 0)),
        0,
      );
      const leaseObj = acq?.lease ?? {};
      const leaseEpoch = Number(leaseObj.epoch ?? sessionObj.epoch ?? 1);
      const hostId = sessionObj.host_id || "unassigned";

      attachedMeta = {
        classification: canonicalMatch?.classification ?? {},
        session: sessionObj,
      };
      attachedState = createAttachedState(attachedMeta, {
        sessionId: canonicalSessionId,
        readOnly: false,
        driverMode: true,
        toolLocality,
        sinceSeq,
      });
      attachedState.epoch = leaseEpoch;
      attachedState.lastSeq = Math.max(sinceSeq, effectiveHistoryMaxSeq);
      nativeMirrorActive = true;
      initialHistoryMaxSeq = effectiveHistoryMaxSeq;
      mirrorRecords = new Map();
      for (const d of effectiveHistoryDeltas) {
        if (d && typeof d.seq === "number" && d.seq > sinceSeq) {
          mirrorRecords.set(d.seq, { delta: d, casOutput: null });
        }
      }
      reconnectAttempts = 0;

      // Hydrate any CAS blobs referenced in the checkpoint before omp opens the file.
      if (typeof acq?.checkpoint_text === "string" && acq.checkpoint_text) {
        await hydrateBlobsFromCas(acq.checkpoint_text, blobSyncOptions);
      }

      // Reuse the already-running ambient `vakhta llm-shim` process directly by
      // rewriting its route URLs to `/s/<canonicalSessionId>/r/<route>`. One
      // loopback shim serves any session ID dynamically, so spawning a second
      // `vakhta llm-shim` subprocess is unnecessary. Select the target model
      // directly from `unifiedCfg` instead of calling `modelRegistry.getProviderModels()`,
      // which avoids omp's ~9-10s full-catalog composition under 1-vCPU WASM.
      let shimHandle = null;
      const registeredProviders = [];
      const previousModel = ctx.model ?? null;
      let chosenModel = null;
      let activeModelLabel = "";
      let deltaModel = null;
      for (let i = effectiveHistoryDeltas.length - 1; i >= 0; i -= 1) {
        const m = effectiveHistoryDeltas[i]?.payload?.model;
        if (typeof m === "string" && m.trim()) {
          deltaModel = m.trim();
          break;
        }
      }
      const preferred =
        acq?.preferred_model ||
        sessionObj.preferred_model ||
        deltaModel ||
        (preserveCurrent ? ctx.model?.id : null) ||
        null;

      try {
        let routes = [];
        let localToken = null;
        if (
          ambientShimHandle &&
          Array.isArray(ambientShimHandle.info?.routes) &&
          ambientShimHandle.info.routes.length > 0 &&
          ambientShimHandle.info?.local_token
        ) {
          routes = rewriteRoutesForSession(
            ambientShimHandle.info.routes,
            canonicalSessionId,
          );
          localToken = ambientShimHandle.info.local_token;
        } else {
          shimHandle = await spawnLlmShim(canonicalSessionId, cliOptions);
          routes = Array.isArray(shimHandle.info?.routes)
            ? shimHandle.info.routes
            : [];
          localToken = shimHandle.info?.local_token ?? null;
        }
        const unifiedCfg = localToken
          ? buildUnifiedVakhtaProviderConfig(routes, localToken)
          : null;
        if (unifiedCfg && typeof pi.registerProvider === "function") {
          pi.registerProvider("vakhta", unifiedCfg);
          registeredProviders.push("vakhta");
        }
        chosenModel =
          (unifiedCfg
            ? selectModelFromProviderConfig(
                "vakhta",
                unifiedCfg,
                preferred,
                ctx.model,
              )
            : null) ??
          selectPreferredOmpModel(
            ctx.modelRegistry,
            registeredProviders,
            preferred,
          );
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        notify(
          ctx,
          `vakhta llm-shim setup warning (${msg}); using current omp model.`,
          "warning",
        );
      }

      const shouldPreserveLocal = preserveCurrent && !acq?.checkpoint_text;
      let driverFilePath = null;
      let initialText = "";
      if (shouldPreserveLocal) {
        driverFilePath = ctx?.sessionManager?.getSessionFile?.() ?? null;
      } else {
        const driverFile = writeDriverCheckpointFile(
          canonicalSessionId,
          attachedMeta,
          acq?.checkpoint_text ?? null,
          Array.from(mirrorRecords.values()),
          {
            ...mirrorOptions,
            cwd: ctx.cwd || process.cwd(),
            provider: chosenModel?.provider ?? ctx.model?.provider,
            model: chosenModel?.id ?? ctx.model?.id,
            api: chosenModel?.api ?? ctx.model?.api,
          },
        );
        driverFilePath = driverFile.filePath;
        initialText = existsSync(driverFilePath)
          ? readFileSync(driverFilePath, "utf8")
          : "";
      }

      const drv = {
        sessionId: canonicalSessionId,
        driverId,
        epoch: leaseEpoch,
        hostId,
        toolLocality,
        sessionFile: driverFilePath,
        switchConfirmed: shouldPreserveLocal,
        autoManaged: shouldPreserveLocal,
        turnInFlight: false,
        shimHandle,
        mcpBridge: null,
        heartbeatTimer: null,
        heartbeatInFlight: false,
        consecutiveHeartbeatFailures: 0,
        registeredProviders,
        previousModel,
        savedLocalTools: null,
        remoteToolNames: [],
        uploadedBlobs: new Set(),
        lastCheckpointedText: initialText,
      };
      driverState = drv;

      if (!shouldPreserveLocal) {
        const switchRes = await runInternalSwitch(() =>
          ctx.switchSession(driverFilePath),
        );
        if (driverState !== drv) return;
        if (switchRes?.cancelled) {
          notify(
            ctx,
            `Warning: omp did not switch to ${driverFilePath}; checkpoint upload disabled to protect remote history.`,
            "warning",
          );
        } else {
          drv.switchConfirmed = true;
        }
      }

      if (chosenModel && typeof pi.setModel === "function") {
        try {
          await pi.setModel(chosenModel);
          activeModelLabel = `, model=${chosenModel.id}`;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          notify(ctx, `vakhta setModel warning (${msg})`, "warning");
        }
      }

      await applyDriverToolLocality(drv, toolLocality, ctx);

      drv.heartbeatTimer = setInterval(() => {
        if (driverState !== drv || drv.heartbeatInFlight) return;
        drv.heartbeatInFlight = true;
        void driverHeartbeat(
          drv.sessionId,
          {
            driverId: drv.driverId,
            epoch: drv.epoch,
            ttlSecs: driverLeaseTtlSecs,
            tools: drv.toolLocality,
          },
          activeCliOptions({}, drv),
        )
          .then((resp) => {
            if (driverState !== drv) return;
            drv.consecutiveHeartbeatFailures = 0;
            let uiDirty = false;
            if (attachedState && attachedState.sessionId === drv.sessionId) {
              if (!attachedState.connected || attachedState.reconnecting) {
                attachedState.connected = true;
                attachedState.reconnecting = false;
                uiDirty = true;
              }
              if (
                typeof attachedState.lastError === "string" &&
                attachedState.lastError.startsWith("heartbeat:")
              ) {
                attachedState.lastError = null;
                uiDirty = true;
              }
            }
            const liveHost = resp?.host_id;
            if (
              typeof liveHost === "string" &&
              liveHost &&
              liveHost !== "unassigned" &&
              liveHost !== drv.hostId
            ) {
              drv.hostId = liveHost;
              if (attachedState && attachedState.sessionId === drv.sessionId) {
                attachedState.hostId = liveHost;
                uiDirty = true;
              }
            }
            if (uiDirty) {
              syncUI(currentCtx);
            }
          })
          .catch(async (err) => {
            if (driverState !== drv) return;
            const msg = err instanceof Error ? err.message : String(err);
            const hadOfflineFailures =
              (drv.consecutiveHeartbeatFailures || 0) > 0;
            drv.consecutiveHeartbeatFailures =
              (drv.consecutiveHeartbeatFailures || 0) + 1;
            const isConflict = isDriverLeaseConflictError(msg);
            const stolenByOther = /already\s+driven\s+by/i.test(msg);

            // If our own lease expired while offline (subway/tunnel/Wi-Fi->cellular
            // handover) and nobody else took it over, transparently re-acquire it
            // without forcing the user out of their session.
            if (isConflict && !stolenByOther && hadOfflineFailures) {
              try {
                const reacq = await driverAcquire(
                  drv.sessionId,
                  {
                    driverId: drv.driverId,
                    tools: drv.toolLocality,
                    ttlSecs: driverLeaseTtlSecs,
                    drainTimeoutSecs: 5,
                    force: false,
                  },
                  activeCliOptions({}, drv),
                );
                if (driverState !== drv) return;
                const nextEpoch = Number(
                  reacq?.lease?.epoch ?? reacq?.session?.epoch ?? drv.epoch,
                );
                drv.epoch = nextEpoch;
                drv.consecutiveHeartbeatFailures = 0;
                if (
                  attachedState &&
                  attachedState.sessionId === drv.sessionId
                ) {
                  attachedState.epoch = nextEpoch;
                  attachedState.connected = true;
                  attachedState.reconnecting = false;
                  attachedState.lastError = null;
                  syncUI(currentCtx);
                }
                notify(
                  currentCtx,
                  `Reconnected driver lease for ${drv.sessionId} (epoch ${nextEpoch}).`,
                  "info",
                );
                return;
              } catch {
                // Fall through to detach if another driver took over or re-acquire failed.
              }
            }

            if (isConflict) {
              notify(
                currentCtx,
                `Lost driver lease for ${drv.sessionId} (${msg}); detaching.`,
                "warning",
              );
              void detach(currentCtx, { leaseLost: true, silent: true });
            } else if (attachedState) {
              // Transient connectivity drop (handover/tunnel): keep driving and
              // wait for network recovery rather than discarding the session.
              attachedState.connected = false;
              attachedState.reconnecting = true;
              attachedState.lastError = `heartbeat: offline (${msg})`;
              syncUI(currentCtx);
            }
          })
          .finally(() => {
            drv.heartbeatInFlight = false;
          });
      }, driverHeartbeatIntervalMs);
      drv.heartbeatTimer.unref();

      syncUI(ctx);
      notify(
        ctx,
        `Driving ${sessionId} (${hostId === "unassigned" ? "pool" : hostId}, tools=${drv.toolLocality}${activeModelLabel}) — /vakhta detach to release`,
        "info",
      );
      return;
    }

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
    let steerOnly = false;
    let force = false;
    let tools;
    let sinceSeq;
    let sessionId = null;

    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (tok === "--ro" || tok === "--read-only") {
        readOnly = true;
      } else if (tok === "--steer-only") {
        steerOnly = true;
      } else if (tok === "--force") {
        force = true;
      } else if (tok === "--tools") {
        const rawVal = String(tokens[++i] ?? "").toLowerCase();
        if (rawVal !== "remote" && rawVal !== "local") {
          throw new Error(
            `Invalid --tools value '${rawVal}'; expected remote or local`,
          );
        }
        tools = rawVal;
      } else if (tok.startsWith("--tools=")) {
        const rawVal = tok.slice("--tools=".length).toLowerCase();
        if (rawVal !== "remote" && rawVal !== "local") {
          throw new Error(
            `Invalid --tools value '${rawVal}'; expected remote or local`,
          );
        }
        tools = rawVal;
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

    await attachToSession(
      sessionId,
      { readOnly, steerOnly, force, tools, sinceSeq },
      ctx,
    );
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

        case "tools": {
          const target = String(rest[0] ?? "").toLowerCase();
          if (!driverState) {
            throw new Error(
              "Not driving a vakhta session. Run /vakhta attach <id> first.",
            );
          }
          if (!target) {
            postTranscript(
              `[vakhta] active tool locality for ${driverState.sessionId}: ${driverState.toolLocality} (remote tools: ${driverState.remoteToolNames.join(", ") || "none"})`,
            );
            return;
          }
          if (target !== "remote" && target !== "local") {
            throw new Error("Usage: /vakhta tools <remote|local>");
          }
          await applyDriverToolLocality(driverState, target, ctx);
          try {
            await driverHeartbeat(
              driverState.sessionId,
              {
                driverId: driverState.driverId,
                epoch: driverState.epoch,
                ttlSecs: driverLeaseTtlSecs,
                tools: driverState.toolLocality,
              },
              activeCliOptions({}, driverState),
            );
          } catch {
            // Next heartbeat tick will retry.
          }
          notify(
            ctx,
            `Switched ${driverState.sessionId} tools to ${driverState.toolLocality}`,
            "info",
          );
          return;
        }

        case "status": {
          const { env, envFile, loadedFromFile } = resolveVakhtaEnv(
            cliOptions.env ?? process.env,
            { envFile: cliOptions.envFile, homeDir: cliOptions.homeDir },
          );
          const modeLabel = attachedState?.readOnly
            ? "read-only"
            : driverState
              ? `driver (tools=${driverState.toolLocality}, driver_id=${driverState.driverId})`
              : "steer";
          const lines = [
            `Vakhta server: ${env.VAKHTA_SERVER_URL || "http://127.0.0.1:8080"}${loadedFromFile ? ` (from ${envFile})` : ""}`,
            attachedState
              ? `Attached: ${attachedState.sessionId} (host=${attachedState.hostId}${attachedState.pinnedHostId ? " pinned" : ""}, epoch=${attachedState.epoch}, seq=${attachedState.lastSeq}, mode=${modeLabel}, view=${nativeMirrorActive ? "native" : "cards"}, connected=${attachedState.connected})`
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
            else if (tok === "--tag") {
              params.tags = params.tags || [];
              params.tags.push(rest[++i]);
            } else if (tok === "--id") params.id = rest[++i];
            else if (tok === "--no-attach") autoAttach = false;
            else promptParts.push(tok);
          }
          if (promptParts.length > 0) params.prompt = promptParts.join(" ");
          const created = await createSession(params, activeCliOptions());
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
          const looksExplicitSession = (tok) =>
            Boolean(tok) &&
            (tok.startsWith("sess-") ||
              /^[a-z]+-[a-z]+-[a-z]+-\d+$/.test(tok) ||
              cachedSessions.some((e) => e?.session?.session_id === tok));
          if (
            rest.length >= 2 &&
            (looksExplicitSession(rest[0]) || !targetId)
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

        case "tag": {
          let targetId = attachedState?.sessionId ?? null;
          const add = [];
          const remove = [];
          let setTags = null;
          const positional = [];
          for (let i = 0; i < rest.length; i += 1) {
            const tok = rest[i];
            if (tok === "--add" && rest[i + 1]) add.push(rest[++i]);
            else if (tok === "--remove" && rest[i + 1]) remove.push(rest[++i]);
            else if (tok === "--set" && rest[i + 1]) {
              setTags = rest[++i]
                .split(",")
                .map((t) => t.trim())
                .filter(Boolean);
            } else {
              positional.push(tok);
            }
          }
          if (positional.length > 0) {
            const firstPos = positional[0];
            if (
              !targetId ||
              firstPos.startsWith("sess-") ||
              /^[a-z]+-[a-z]+-[a-z]+-\d+$/.test(firstPos) ||
              cachedSessions.some((e) => e?.session?.session_id === firstPos)
            ) {
              targetId = positional.shift();
            }
            for (const tok of positional) {
              if (tok.startsWith("-")) remove.push(tok.slice(1));
              else add.push(tok.startsWith("+") ? tok.slice(1) : tok);
            }
          }
          if (!targetId) {
            throw new Error(
              "Usage: /vakhta tag [session-id] [--add <tag>...] [--remove <tag>...] [--set <a,b>]",
            );
          }
          const updated = await updateSessionTags(
            targetId,
            { add, remove, set: setTags },
            cliOptions,
          );
          const resolvedTagId = updated?.session?.session_id || targetId;
          const tags = Array.isArray(updated?.session?.tags)
            ? updated.session.tags
            : [];
          const applied = Array.isArray(updated?.applied_tag_shares)
            ? updated.applied_tag_shares.length
            : 0;
          notify(
            ctx,
            `Tags for ${resolvedTagId}: [${tags.join(", ")}] (${applied} default share(s) active)`,
            "info",
          );
          return;
        }

        case "rm": {
          if (rest.length === 0)
            throw new Error("Usage: /vakhta rm <session-id...>");
          const removed = await removeSessions(rest, cliOptions);
          const removedIds = Array.isArray(removed)
            ? removed
                .map((r) => r?.session_id)
                .filter((id) => typeof id === "string" && id.length > 0)
            : rest;
          const effectiveRemoved = removedIds.length > 0 ? removedIds : rest;
          if (
            attachedState &&
            (effectiveRemoved.includes(attachedState.sessionId) ||
              rest.includes(attachedState.sessionId))
          ) {
            await detach(ctx, { silent: true });
          }
          notify(ctx, `Removed ${effectiveRemoved.join(", ")}`, "info");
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
            sub.startsWith("--") ||
            sub.startsWith("sess-") ||
            sub.includes("-") ||
            cachedSessions.some((e) =>
              String(e?.session?.session_id ?? "")
                .toLowerCase()
                .includes(sub.toLowerCase()),
            )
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
      if (sub === "tools") {
        const argPrefix = parts[1] ?? "";
        const opts = ["remote", "local"].filter((o) => o.startsWith(argPrefix));
        return opts.length > 0
          ? opts.map((o) => ({ value: `tools ${o}`, label: o }))
          : null;
      }
      if (
        [
          "attach",
          "switch",
          "steer",
          "pin",
          "unpin",
          "tag",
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
      "Inspect and control remote vakhta agent sessions. Actions: sessions, runners, status, tail (recent session deltas), new, steer, pin, unpin, tag, rm.",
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
        case "tag": {
          const targetId = params.session_id || attachedState?.sessionId;
          if (!targetId) throw new Error("vakhta tag requires session_id");
          const add = Array.isArray(params.add_tags)
            ? params.add_tags.map((t) => String(t).trim()).filter(Boolean)
            : [];
          const remove = Array.isArray(params.remove_tags)
            ? params.remove_tags.map((t) => String(t).trim()).filter(Boolean)
            : [];
          const set = Array.isArray(params.set_tags)
            ? params.set_tags.map((t) => String(t).trim()).filter(Boolean)
            : null;
          const updated = await updateSessionTags(
            targetId,
            { add, remove, set },
            opts,
          );
          const resolvedId = updated?.session?.session_id || targetId;
          const tags = Array.isArray(updated?.session?.tags)
            ? updated.session.tags
            : [];
          const applied = Array.isArray(updated?.applied_tag_shares)
            ? updated.applied_tag_shares.length
            : 0;
          return {
            content: [
              {
                type: "text",
                text: `Tags for ${resolvedId}: [${tags.join(", ")}] (${applied} default share(s) active)`,
              },
            ],
            details: {
              sessionId: resolvedId,
              tags,
              appliedTagShares: applied,
            },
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

  const isAutoManagedMode = () => {
    if (testOptions.autoManageSessions !== undefined) {
      return Boolean(testOptions.autoManageSessions);
    }
    const { env: envObj } = resolveVakhtaEnv(cliOptions.env ?? process.env, {
      envFile: cliOptions.envFile,
      homeDir: cliOptions.homeDir,
    });
    return Boolean(
      envObj?.VAKHTA_TAB_GRANT_ID || envObj?.VAKHTA_AUTO_SESSION === "1",
    );
  };

  let autoCreateInFlight = null;

  pi.on("input", async (event, ctx) => {
    currentCtx = ctx;
    if (event.source === "extension") return undefined;

    const text = String(event.text ?? "");
    const trimmed = text.trim();
    if (!trimmed) return undefined;

    // Keep slash commands local so /vakhta detach, /vakhta switch, /quit, etc. always work.
    if (trimmed.startsWith("/")) return undefined;

    // In managed environments (e.g. tabnet browser shell), automatically turn any
    // new omp conversation into a vakhta-managed session before the first LLM turn.
    // This enforces `session:create` and guarantees durability + runner restack on exit/tab close.
    if (!attachedState) {
      if (!isAutoManagedMode()) return undefined;
      if (autoCreateInFlight) {
        return autoCreateInFlight;
      }
      const pending = (async () => {
        try {
          if (ambientRefreshInFlight) {
            try {
              await ambientRefreshInFlight;
            } catch {
              // Fall back to short-lived CLI if ambient shim failed to start.
            }
          }
          const fastCliOptions = activeCliOptions({
            timeoutMs: Math.min(cliOptions.timeoutMs ?? 12_000, 12_000),
          });
          const driverId = `omp-${hostname()}-${process.pid}`;
          const driverTools = resolveDefaultToolsLocality(
            undefined,
            cliOptions.env ?? process.env,
            { homeDir: cliOptions.homeDir },
          );
          const created = await createSession(
            {
              driverId,
              driverTools,
              driverTtlSecs: driverLeaseTtlSecs,
            },
            fastCliOptions,
          );
          const createdId = created?.session?.session_id;
          if (!createdId) {
            throw new Error("vakhta new response did not include session_id");
          }
          await attachToSession(
            createdId,
            {
              readOnly: false,
              preserveCurrentSession: true,
              driverId,
              tools: driverTools,
              preAcquired: created?.lease ? created : null,
            },
            ctx,
          );
          if (!driverState) {
            notify(
              ctx,
              `Created ${createdId} but could not acquire driver lease; run /vakhta attach ${createdId}.`,
              "warning",
            );
            return { handled: true };
          }
          return undefined;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          notify(
            ctx,
            `Cannot start a new vakhta session: ${msg}. Use /vakhta attach <id> to attach to an existing authorized session.`,
            "error",
          );
          return { handled: true };
        }
      })();
      autoCreateInFlight = pending;
      try {
        return await pending;
      } finally {
        if (autoCreateInFlight === pending) {
          autoCreateInFlight = null;
        }
      }
    }

    // In exclusive driver mode, local omp runs the agent turn natively
    // (preserving image paste, thinking, model calls via vakhta llm-shim, and
    // remote MCP tool execution via vakhta mcp).
    if (driverState) return undefined;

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

  pi.on("before_agent_start", (event, ctx) => {
    if (!driverState) return undefined;
    driverState.turnInFlight = true;
    // Defer the early checkpoint until well past prompt submission and initial
    // steering so spawning `vakhta driver checkpoint` (~900ms on 1-vCPU WASM)
    // never contends with prompt rendering or queued steering input; short
    // turns still persist immediately in `agent_end`.
    scheduleDriverCheckpoint(driverState, ctx || currentCtx, 10_000);
    const localityNote =
      driverState.toolLocality === "remote"
        ? `Remote host MCP tools (${driverState.remoteToolNames.join(", ") || "none"}) execute on ${driverState.hostId} over mTLS.`
        : "Tools are currently set to local workstation execution (/vakhta tools remote to target the remote host).";
    const addendum = `\n\n[Vakhta Driver Session]\nYou are driving remote vakhta session ${driverState.sessionId} (host=${driverState.hostId}). ${localityNote}`;
    if (typeof event?.systemPrompt === "string") {
      return { systemPrompt: `${event.systemPrompt}${addendum}` };
    }
    return undefined;
  });

  pi.on("turn_end", (_event, ctx) => {
    currentCtx = ctx;
    // Skip spawning a checkpoint subprocess mid-stream between turns so
    // queued steering messages drain immediately without 1-vCPU contention;
    // `agent_end` and `teardownDriver` persist the full transcript.
  });

  pi.on("agent_end", async (_event, ctx) => {
    currentCtx = ctx;
    if (!driverState) return;
    driverState.turnInFlight = false;
    try {
      await syncDriverCheckpoint(ctx);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      notify(ctx, `vakhta checkpoint sync failed: ${msg}`, "warning");
    }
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

  let ambientRefreshInFlight = null;
  let ambientRetryTimer = null;
  const ambientRetryDelaysMs = testOptions.ambientRetryDelaysMs ?? [
    300, 500, 800, 1200, 1500, 2000, 2000, 2000,
  ];
  const clearAmbientRetry = () => {
    if (ambientRetryTimer) {
      clearTimeout(ambientRetryTimer);
      ambientRetryTimer = null;
    }
  };

  const SNAPSHOT_PLACEHOLDER_BASE_URL =
    "http://127.0.0.1:41973/s/llm-gateway/r/claude-pro-max";
  const SNAPSHOT_PLACEHOLDER_MODEL_ID = "claude-opus-5-5";
  const refreshAmbientProvider = async (ctx = currentCtx, options = {}) => {
    if (typeof pi.registerProvider !== "function") return false;
    if (ambientRefreshInFlight) return ambientRefreshInFlight;
    const allowRetry = Boolean(options.allowRetry);
    const retryAttempt = Number(options.retryAttempt ?? 0);

    ambientRefreshInFlight = (async () => {
      const baseEnv = cliOptions.env ?? process.env;
      const explicitEnvFile = cliOptions.envFile ?? baseEnv?.VAKHTA_ENV_FILE;
      const placeholderBaseUrl =
        baseEnv?.VAKHTA_SNAPSHOT_BASE_URL || SNAPSHOT_PLACEHOLDER_BASE_URL;
      const resolved = resolveVakhtaEnv(baseEnv, {
        envFile: cliOptions.envFile,
        homeDir: cliOptions.homeDir,
      });
      // When an explicit env file (for example `/run/vakhta/env.sh` in a
      // build-time VM snapshot) has not been staged yet and no explicit server
      // URL is configured, skip spawning the shim until credentials arrive.
      // Register an in-memory placeholder provider matching the default
      // brokered Claude model and deterministic loopback shim URL so SIGCONT
      // swaps routes and API key in memory without invoking `pi.setModel()`.
      if (
        explicitEnvFile &&
        !resolved.loadedFromFile &&
        !resolved.env.VAKHTA_SERVER_URL
      ) {
        if (
          baseEnv?.VAKHTA_SNAPSHOT_PLACEHOLDER === "1" &&
          !ambientProviderConfig
        ) {
          const placeholderId =
            baseEnv?.VAKHTA_SNAPSHOT_MODEL_ID || SNAPSHOT_PLACEHOLDER_MODEL_ID;
          pi.registerProvider("vakhta", {
            baseUrl: placeholderBaseUrl,
            api: "anthropic-messages",
            apiKey: "vakhta-mtls",
            models: [
              {
                id: placeholderId,
                name: placeholderId,
                api: "anthropic-messages",
                baseUrl: placeholderBaseUrl,
                reasoning: true,
                input: ["text", "image"],
                cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
                contextWindow: 200_000,
                maxTokens: 16_384,
              },
            ],
          });
        }
        return false;
      }

      try {
        const preferredBind = !ambientShimHandle
          ? baseEnv?.VAKHTA_LLM_SHIM_BIND
          : undefined;
        let shim;
        try {
          shim = await spawnLlmShim("llm-gateway", {
            ...cliOptions,
            ...(preferredBind ? { bind: preferredBind } : {}),
            timeoutMs:
              testOptions.eagerShimTimeoutMs ?? (allowRetry ? 5_000 : 15_000),
          });
        } catch (err) {
          if (!preferredBind) throw err;
          // Fall back to an ephemeral loopback port if the fixed port is busy.
          shim = await spawnLlmShim("llm-gateway", {
            ...cliOptions,
            timeoutMs:
              testOptions.eagerShimTimeoutMs ?? (allowRetry ? 5_000 : 15_000),
          });
        }
        const routes = Array.isArray(shim.info?.routes) ? shim.info.routes : [];
        const unifiedCfg = buildUnifiedVakhtaProviderConfig(
          routes,
          shim.info?.local_token,
        );
        if (!unifiedCfg) {
          shim.stop();
          return false;
        }
        clearAmbientRetry();
        const prevShim = ambientShimHandle;
        ambientShimHandle = shim;
        ambientProviderConfig = unifiedCfg;
        const activeCtx = ctx ?? currentCtx;
        // Calling registerProvider from the same extension replaces the
        // in-memory `vakhta` runtime overlays (dropping any placeholder
        // `default` model) without triggering `#reloadStaticModels` or
        // runtime discovery across unrelated providers.
        pi.registerProvider("vakhta", unifiedCfg);
        const agentHome =
          cliOptions.homeDir ??
          (cliOptions.env ?? process.env)?.HOME ??
          homedir();
        const placeholderModelsPath = join(
          agentHome,
          ".omp",
          "agent",
          "models.yml",
        );
        try {
          if (existsSync(placeholderModelsPath)) {
            const rawModels = readFileSync(placeholderModelsPath, "utf8");
            if (
              rawModels.includes("apiKey: vakhta-mtls") &&
              rawModels.includes("id: default")
            ) {
              unlinkSync(placeholderModelsPath);
            }
          }
        } catch {
          // Best-effort cleanup of legacy placeholder models.yml.
        }
        const routesStamp = baseEnv?.VAKHTA_ROUTES_STAMP;
        if (routesStamp) {
          try {
            writeFileSync(routesStamp, "1\n");
          } catch {
            // Best-effort stamp for guest omp wrapper.
          }
        }
        if (prevShim && prevShim !== shim) {
          try {
            prevShim.stop();
          } catch {
            // Ignore prior shim teardown errors.
          }
        }
        // Check against `unifiedCfg.models` directly BEFORE querying
        // `modelRegistry.getProviderModels()` — in omp, calling any registry
        // lookup after `registerProvider` can trigger full-catalog composition
        // (~10s under WASM) when runtime model modifiers are present.
        const alreadyBound =
          Boolean(activeCtx?.model) &&
          activeCtx.model.provider === "vakhta" &&
          unifiedCfg.models.some(
            (m) =>
              m.id === activeCtx.model.id &&
              (m.api || unifiedCfg.api) === activeCtx.model.api &&
              (m.baseUrl || unifiedCfg.baseUrl) === activeCtx.model.baseUrl,
          );
        if (
          !alreadyBound &&
          activeCtx?.modelRegistry &&
          typeof pi.setModel === "function" &&
          (!activeCtx.model ||
            activeCtx.model.id === "default" ||
            activeCtx.model.baseUrl === placeholderBaseUrl)
        ) {
          const preferred = selectPreferredOmpModel(
            activeCtx.modelRegistry,
            ["vakhta"],
            undefined,
          );
          if (preferred) {
            try {
              await pi.setModel(preferred);
            } catch {
              // Best-effort switch off placeholder model after route reload.
            }
          }
        }
        syncUI(activeCtx);
        return true;
      } catch {
        // Control plane or Nebula VPN tunnel may still be completing its initial
        // handshake after SIGUSR1; retry with short backoff before giving up.
        if (allowRetry && retryAttempt < ambientRetryDelaysMs.length) {
          clearAmbientRetry();
          const delayMs = ambientRetryDelaysMs[retryAttempt];
          ambientRetryTimer = setTimeout(() => {
            ambientRetryTimer = null;
            void refreshAmbientProvider(currentCtx, {
              allowRetry: true,
              retryAttempt: retryAttempt + 1,
            });
          }, delayMs);
          ambientRetryTimer.unref?.();
        }
        return false;
      }
    })();

    try {
      return await ambientRefreshInFlight;
    } finally {
      ambientRefreshInFlight = null;
    }
  };

  const onSigCont = () => {
    const baseEnv = cliOptions.env ?? process.env;
    const explicitEnvFile = cliOptions.envFile ?? baseEnv?.VAKHTA_ENV_FILE;
    const resolved = resolveVakhtaEnv(baseEnv, {
      envFile: cliOptions.envFile,
      homeDir: cliOptions.homeDir,
    });
    // Use SIGCONT (never SIGUSR1, which triggers Bun's built-in JS inspector on
    // port 9229 and degrades JSC performance, and never SIGUSR2, which triggers
    // Node.js diagnostic report dumps). When credentials are staged, reload live
    // vakhta routes; at snapshot build time (no credentials yet), compact the
    // JSC heap before capturing memory.
    if (
      !explicitEnvFile ||
      resolved.loadedFromFile ||
      resolved.env.VAKHTA_SERVER_URL
    ) {
      if (!ambientRefreshInFlight) {
        clearAmbientRetry();
      }
      void refreshAmbientProvider(currentCtx, {
        allowRetry: true,
        retryAttempt: 0,
      });
      return;
    }
    if (
      baseEnv?.VAKHTA_SNAPSHOT_GC === "1" &&
      typeof globalThis.Bun?.gc === "function"
    ) {
      try {
        globalThis.Bun.gc(true);
      } catch {
        // Ignore GC errors.
      }
    }
  };
  const registerSignals =
    testOptions.registerSignals !== false &&
    typeof process.on === "function" &&
    process.platform !== "win32";
  if (registerSignals) {
    process.on("SIGCONT", onSigCont);
  }

  pi.on("session_shutdown", async (_event, ctx) => {
    clearAmbientRetry();
    if (registerSignals && typeof process.off === "function") {
      process.off("SIGCONT", onSigCont);
    }
    await detach(ctx, {
      silent: true,
      skipSessionRestore: true,
      shuttingDown: true,
    });
    if (ambientShimHandle) {
      try {
        ambientShimHandle.stop();
      } catch {
        // Ignore teardown errors.
      }
      ambientShimHandle = null;
      ambientProviderConfig = null;
    }
  });

  // Eagerly query vakhtad's brokered LLM routes during extension load so omp's
  // ModelRegistry has `vakhta/<models>` populated before initial default model
  // and `enabledModels` resolution runs.
  if (
    typeof pi.registerProvider === "function" &&
    testOptions.eagerProvider !== false
  ) {
    await refreshAmbientProvider(currentCtx);
  }
}
