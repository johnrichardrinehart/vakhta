import {
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { casGetToFile, casPutFile } from "./client.mjs";
import {
  sanitizeSessionFileName,
  writeNativeSessionMirror,
} from "./session-mirror.mjs";

const BLOB_SHA256_RE = /blob:sha256:([0-9a-fA-F]{64})/g;

/**
 * Extract all unique lowercase 64-hex SHA-256 digests referenced via `blob:sha256:<hex>`.
 */
export function extractBlobSha256Digests(text) {
  const seen = new Set();
  const str = String(text ?? "");
  let match;
  BLOB_SHA256_RE.lastIndex = 0;
  while ((match = BLOB_SHA256_RE.exec(str)) !== null) {
    seen.add(match[1].toLowerCase());
  }
  return Array.from(seen);
}

/**
 * Resolve omp's content-addressed blob directory (`~/.omp/agent/blobs`).
 */
export function resolveOmpBlobsDir(options = {}) {
  if (options.blobsDir) return options.blobsDir;
  const home = options.homeDir ?? homedir();
  return join(home, ".omp", "agent", "blobs");
}

/**
 * Ensure all `blob:sha256:<hex>` digests referenced in `text` exist locally in
 * `~/.omp/agent/blobs/<hex>` by downloading missing objects from `/v1/cas`.
 */
export async function hydrateBlobsFromCas(text, options = {}) {
  const digests = extractBlobSha256Digests(text);
  if (digests.length === 0) return { hydrated: [], failed: [] };

  const blobsDir = resolveOmpBlobsDir(options);
  mkdirSync(blobsDir, { recursive: true });

  const hydrated = [];
  const failed = [];
  for (const digest of digests) {
    const destPath = join(blobsDir, digest);
    if (existsSync(destPath)) continue;
    const tmpPath = `${destPath}.tmp.${process.pid}.${Date.now()}`;
    try {
      await casGetToFile(digest, tmpPath, options.cliOptions ?? {});
      renameSync(tmpPath, destPath);
      hydrated.push(digest);
    } catch (err) {
      failed.push({
        digest,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }
  return { hydrated, failed };
}

/**
 * Upload any `blob:sha256:<hex>` objects referenced in `text` that exist locally
 * in `~/.omp/agent/blobs/<hex>` and have not yet been uploaded to `/v1/cas`.
 */
export async function uploadBlobsToCas(
  text,
  uploadedSet = new Set(),
  options = {},
) {
  const digests = extractBlobSha256Digests(text);
  if (digests.length === 0) return { uploaded: [], failed: [] };

  const blobsDir = resolveOmpBlobsDir(options);
  const uploaded = [];
  const failed = [];

  for (const digest of digests) {
    if (uploadedSet.has(digest)) continue;
    const candidates = [
      join(blobsDir, digest),
      join(blobsDir, `${digest}.png`),
      join(blobsDir, `${digest}.webp`),
      join(blobsDir, `${digest}.jpg`),
      join(blobsDir, `${digest}.jpeg`),
      join(blobsDir, `${digest}.gif`),
    ];
    const foundPath = candidates.find((p) => existsSync(p));
    if (!foundPath) continue;
    try {
      await casPutFile(foundPath, options.cliOptions ?? {});
      uploadedSet.add(digest);
      uploaded.push(digest);
    } catch (err) {
      failed.push({
        digest,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }
  return { uploaded, failed };
}

function findSessionHeaderIndex(lines) {
  const limit = Math.min(lines.length, 5);
  for (let i = 0; i < limit; i += 1) {
    const trimmed = lines[i]?.trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === "object" && parsed.type === "session") {
        return i;
      }
    } catch {
      return -1;
    }
  }
  return -1;
}

function isValidOmpSessionJsonl(text) {
  const trimmed = String(text ?? "").trim();
  if (!trimmed) return false;
  const lines = trimmed.split(/\r?\n/, 6);
  return findSessionHeaderIndex(lines) !== -1;
}

/**
 * Write a driver-mode local omp v3 session `.jsonl` file from the authoritative
 * checkpoint text (or fall back to synthesizing one from historical deltas).
 */
export function writeDriverCheckpointFile(
  sessionId,
  sessionMeta,
  checkpointText,
  fallbackRecords = [],
  options = {},
) {
  if (isValidOmpSessionJsonl(checkpointText)) {
    const mirrorDir =
      options.mirrorDir ||
      join(
        options.homeDir || homedir(),
        ".omp",
        "agent",
        "sessions",
        "vakhta-mirrors",
      );
    mkdirSync(mirrorDir, { recursive: true });
    const filePath = join(
      mirrorDir,
      `${sanitizeSessionFileName(sessionId)}.jsonl`,
    );

    // Normalize the session header so omp accepts the cross-host/cross-tab file:
    // omp rejects switchSession with SESSION_CWD_CHANGE_REJECTED if header.cwd
    // differs from the active local cwd, so always align header.cwd to local cwd.
    const lines = String(checkpointText)
      .replace(/\r\n/g, "\n")
      .split("\n")
      .filter((l) => l.trim().length > 0);
    const headerIdx = findSessionHeaderIndex(lines);
    if (headerIdx !== -1) {
      try {
        const header = JSON.parse(lines[headerIdx]);
        const session = sessionMeta?.session ?? sessionMeta ?? {};
        const host =
          session.host_id && session.host_id !== "unassigned"
            ? session.host_id
            : "pool";
        const pin = session.pinned_host_id ? " pinned" : "";
        if (!header.title) {
          header.title = `vakhta: ${sessionId} (${host}${pin})`;
          header.titleSource = "user";
        }
        const targetCwd = options.cwd || process.cwd();
        if (header.cwd && header.cwd !== targetCwd && !header.remoteCwd) {
          header.remoteCwd = header.cwd;
        }
        header.cwd = targetCwd;
        lines[headerIdx] = JSON.stringify(header);
      } catch {
        // Leave header unmodified if parsing unexpectedly fails.
      }
    }

    // Rewrite recorded model_change entries to the active session-bound provider/model
    // when provided so omp's switchSession does not fail restoring an unconfigured provider.
    if (options.provider && options.model) {
      const boundModel = `${options.provider}/${options.model}`;
      for (let i = 0; i < lines.length; i += 1) {
        if (i === headerIdx) continue;
        try {
          const entry = JSON.parse(lines[i]);
          if (entry && entry.type === "model_change") {
            entry.model = boundModel;
            if ("provider" in entry) entry.provider = options.provider;
            if ("modelId" in entry) entry.modelId = options.model;
            lines[i] = JSON.stringify(entry);
          }
        } catch {
          // Leave malformed line untouched.
        }
      }
    }

    const content = `${lines.join("\n")}\n`;
    const tmpPath = `${filePath}.tmp.${process.pid}.${Date.now()}`;
    writeFileSync(tmpPath, content, { encoding: "utf8", mode: 0o600 });
    renameSync(tmpPath, filePath);
    return { filePath, fromCheckpoint: true };
  }

  const mirror = writeNativeSessionMirror(
    sessionId,
    sessionMeta,
    fallbackRecords,
    options,
  );
  return { filePath: mirror.filePath, fromCheckpoint: false };
}

/**
 * Extract a concise single-line summary from the latest assistant message in a
 * v3 omp/psi JSONL session file.
 */
export function extractLastAssistantSummary(jsonlText, maxChars = 200) {
  const lines = String(jsonlText ?? "").split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    try {
      const entry = JSON.parse(trimmed);
      if (entry?.type !== "message" || entry?.message?.role !== "assistant") {
        continue;
      }
      const blocks = Array.isArray(entry.message.content)
        ? entry.message.content
        : [];
      const text = blocks
        .filter((b) => b?.type === "text" && typeof b.text === "string")
        .map((b) => b.text)
        .join(" ")
        .replace(/\s+/g, " ")
        .trim();
      if (text) {
        return text.length <= maxChars
          ? text
          : `${text.slice(0, maxChars - 1)}…`;
      }
    } catch {
      // Skip malformed line.
    }
  }
  return "driver turn checkpoint";
}

export function protocolToOmpApi(protocol) {
  switch (String(protocol ?? "").toLowerCase()) {
    case "anthropic":
      return "anthropic-messages";
    case "openai":
      return "openai-completions";
    case "google":
    case "gemini":
      return "google-generative-ai";
    default:
      return "openai-completions";
  }
}

/**
 * Convert a `vakhta llm-shim --json` route descriptor into an `omp`
 * `pi.registerProvider(name, config)` configuration object.
 */
export function buildProviderConfig(route, localToken) {
  const api = protocolToOmpApi(route.protocol);
  const rawModels =
    Array.isArray(route.models) && route.models.length > 0
      ? route.models
      : [
          route.protocol === "anthropic"
            ? "claude-sonnet-4-5"
            : route.protocol === "google"
              ? "gemini-2.5-pro"
              : "gpt-4.1",
        ];

  const models = rawModels.map((m) => {
    const id = typeof m === "string" ? m : String(m?.id ?? m?.name ?? "");
    const name = typeof m === "string" ? m : String(m?.name ?? m?.id ?? id);
    return {
      id,
      name,
      api,
      baseUrl: route.base_url,
      reasoning: true,
      input: ["text", "image"],
      cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
      contextWindow:
        typeof m === "object" && Number.isFinite(m?.contextWindow)
          ? m.contextWindow
          : 200_000,
      maxTokens:
        typeof m === "object" && Number.isFinite(m?.maxTokens)
          ? m.maxTokens
          : 16_384,
    };
  });

  return {
    baseUrl: route.base_url,
    apiKey: localToken,
    api,
    models,
  };
}

/**
 * Merge all `vakhta llm-shim --json` routes into a single unified `"vakhta"`
 * provider configuration so every brokered model appears as `vakhta/<model>`.
 */
export function buildUnifiedVakhtaProviderConfig(routes, localToken) {
  const validRoutes = Array.isArray(routes)
    ? routes.filter((r) => r?.name && r?.base_url)
    : [];
  if (validRoutes.length === 0) return null;

  const seenIds = new Set();
  const models = [];
  for (const route of validRoutes) {
    const cfg = buildProviderConfig(route, localToken);
    for (const m of cfg.models) {
      if (!m.id || seenIds.has(m.id)) continue;
      seenIds.add(m.id);
      models.push(m);
    }
  }
  const first = validRoutes[0];
  return {
    baseUrl: first.base_url,
    apiKey: localToken,
    api: protocolToOmpApi(first.protocol),
    models,
  };
}

/**
 * Rewrite a running `vakhta llm-shim` instance's route URLs from one session
 * path (`/s/<old>/r/<route>`) to another (`/s/<sessionId>/r/<route>`) so a
 * single loopback shim process can serve both ambient and driver sessions.
 */
export function rewriteRoutesForSession(routes, sessionId) {
  if (!Array.isArray(routes) || !sessionId) return [];
  const encoded = encodeURIComponent(String(sessionId));
  return routes.map((route) => {
    if (!route || typeof route !== "object") return route;
    const rawUrl = String(route.base_url ?? "");
    const nextUrl = rawUrl.replace(/\/s\/[^/]+\/r\//, `/s/${encoded}/r/`);
    return { ...route, base_url: nextUrl };
  });
}

function pickPreferredCandidate(candidates, preferredModel) {
  if (!Array.isArray(candidates) || candidates.length === 0) return null;
  const pref = String(preferredModel ?? "").trim();
  if (pref) {
    const bare = pref.includes("/") ? pref.slice(pref.indexOf("/") + 1) : pref;
    const exact = candidates.find(
      (m) => m.id === pref || m.id === bare || `${m.provider}/${m.id}` === pref,
    );
    if (exact) return exact;
    const partial = candidates.find(
      (m) => m.id.includes(bare) || bare.includes(m.id),
    );
    if (partial) return partial;
  }
  const opusCandidates = candidates.filter((m) => /opus/i.test(m.id));
  const sonnetCandidates = candidates.filter((m) => /sonnet/i.test(m.id));
  const preferredDefault =
    opusCandidates[opusCandidates.length - 1] ||
    sonnetCandidates[sonnetCandidates.length - 1];
  return preferredDefault || candidates[0];
}

/**
 * Reuse an already-finalized omp Model object (preserving internal fields such
 * as `identity` and `compat`) with an updated session `baseUrl` from `cfg`,
 * avoiding `modelRegistry.getProviderModels()` full-catalog composition under
 * 1-vCPU WASM when the active model ID already matches the target model.
 */
export function selectModelFromProviderConfig(
  providerName,
  cfg,
  preferredModel,
  currentModel = null,
) {
  const rawModels = Array.isArray(cfg?.models) ? cfg.models : [];
  if (rawModels.length === 0) return null;
  const candidates = rawModels.map((m) => ({
    ...m,
    provider: providerName,
    api: m.api || cfg.api,
    baseUrl: m.baseUrl || cfg.baseUrl,
  }));
  const picked = pickPreferredCandidate(candidates, preferredModel);
  if (!picked) return null;
  if (
    currentModel &&
    currentModel.provider === providerName &&
    currentModel.id === picked.id
  ) {
    return {
      ...currentModel,
      api: picked.api || currentModel.api,
      baseUrl: picked.baseUrl || currentModel.baseUrl,
    };
  }
  return null;
}

/**
 * Find the best registered omp Model object matching `preferredModel` across
 * the session-bound `vakhta-*` providers.
 */
export function selectPreferredOmpModel(
  modelRegistry,
  registeredProviders,
  preferredModel,
) {
  if (!modelRegistry || !Array.isArray(registeredProviders)) return null;
  let candidates = [];
  if (typeof modelRegistry.getProviderModels === "function") {
    for (const provider of registeredProviders) {
      const list = modelRegistry.getProviderModels(provider);
      if (Array.isArray(list)) candidates.push(...list);
    }
  } else if (typeof modelRegistry.getAvailableForProviders === "function") {
    const list = modelRegistry.getAvailableForProviders(registeredProviders);
    if (Array.isArray(list)) candidates = list;
  } else if (typeof modelRegistry.getAll === "function") {
    const all = modelRegistry.getAll();
    candidates = all.filter((m) => registeredProviders.includes(m?.provider));
  }
  return pickPreferredCandidate(candidates, preferredModel);
}

/**
 * Convert MCP `tools/call` content blocks into omp tool result content blocks,
 * hydrating any `blob:sha256:<hex>` images from `/v1/cas`.
 */
export async function convertMcpContentToOmp(content, options = {}) {
  if (!Array.isArray(content) || content.length === 0) {
    return [{ type: "text", text: "(no output)" }];
  }
  const out = [];
  const blobsDir = resolveOmpBlobsDir(options);
  for (const item of content) {
    if (!item || typeof item !== "object") continue;
    if (item.type === "text" && typeof item.text === "string") {
      out.push({ type: "text", text: item.text });
      continue;
    }
    if (item.type === "image" && typeof item.data === "string") {
      const mimeType = item.mimeType || "image/png";
      const match = item.data.match(/^blob:sha256:([0-9a-fA-F]{64})$/);
      if (match) {
        const digest = match[1].toLowerCase();
        await hydrateBlobsFromCas(item.data, options);
        const localPath = join(blobsDir, digest);
        if (existsSync(localPath)) {
          const b64 = readFileSync(localPath).toString("base64");
          out.push({ type: "image", data: b64, mimeType });
          continue;
        }
      }
      out.push({ type: "image", data: item.data, mimeType });
      continue;
    }
    out.push({ type: "text", text: JSON.stringify(item) });
  }
  return out.length > 0 ? out : [{ type: "text", text: "(no output)" }];
}

/**
 * Create an omp extension tool definition that proxies calls over mTLS to a
 * remote runner's MCP server via `vakhta mcp <sessionId>`.
 */
export function buildRemoteMcpToolDef(tool, hostId, mcpBridge, options = {}) {
  const remoteName = String(tool?.name ?? "remote_tool");
  const localName = options.localName || remoteName;
  const description = `[Remote host: ${hostId}] ${tool?.description || `Run ${remoteName} on ${hostId}`}`;
  const parameters =
    tool?.inputSchema && typeof tool.inputSchema === "object"
      ? tool.inputSchema
      : { type: "object", properties: {} };

  return {
    name: localName,
    label: `Remote ${remoteName} (${hostId})`,
    description,
    promptSnippet: description,
    parameters,
    // Register inactive so registering N remote MCP tools does not trigger N
    // separate system-prompt rebuilds before the single batched setActiveTools().
    defaultInactive: true,
    async execute(_toolCallId, params) {
      const rpcResp = await mcpBridge.request("tools/call", {
        name: remoteName,
        arguments: params && typeof params === "object" ? params : {},
      });
      if (rpcResp?.error) {
        const errMsg = rpcResp.error.message || JSON.stringify(rpcResp.error);
        const approvalId = rpcResp.error.data?.approval_id;
        const suffix = approvalId ? ` (approval_id=${approvalId})` : "";
        return {
          content: [{ type: "text", text: `MCP error: ${errMsg}${suffix}` }],
          isError: true,
          details: { remoteTool: remoteName, hostId, error: rpcResp.error },
        };
      }
      const result = rpcResp?.result ?? {};
      const content = await convertMcpContentToOmp(result.content, options);
      return {
        content,
        isError: Boolean(result.isError),
        details: { remoteTool: remoteName, hostId },
      };
    },
  };
}
