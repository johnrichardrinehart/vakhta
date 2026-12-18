import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolveVakhtaEnv } from "./env.mjs";

export function resolveVakhtaBin(env = process.env, override) {
  return override || env.VAKHTA_BIN || "vakhta";
}

/**
 * Run a short-lived `vakhta` CLI command and capture stdout/stderr.
 */
export function runVakhta(args, options = {}) {
  const { env } = resolveVakhtaEnv(options.env ?? process.env, {
    envFile: options.envFile,
    homeDir: options.homeDir,
  });
  const bin = resolveVakhtaBin(env, options.bin);
  const timeoutMs = options.timeoutMs ?? 30_000;

  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, {
      env,
      cwd: options.cwd,
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stdout = "";
    let stderr = "";
    let settled = false;

    const finish = (err, result) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (options.signal && onAbort) {
        options.signal.removeEventListener("abort", onAbort);
      }
      if (err) reject(err);
      else resolve(result);
    };

    const killChild = () => {
      if (!child.killed) {
        child.kill("SIGTERM");
        setTimeout(() => {
          if (!child.killed) child.kill("SIGKILL");
        }, 400).unref();
      }
    };

    const timer =
      timeoutMs > 0
        ? setTimeout(() => {
            killChild();
            finish(
              new Error(
                `vakhta ${args[0] ?? ""} timed out after ${timeoutMs}ms`,
              ),
            );
          }, timeoutMs)
        : null;
    if (timer) timer.unref();

    const onAbort = options.signal
      ? () => {
          killChild();
          finish(new Error("vakhta command aborted"));
        }
      : null;
    if (options.signal) {
      if (options.signal.aborted) {
        killChild();
        finish(new Error("vakhta command aborted"));
        return;
      }
      options.signal.addEventListener("abort", onAbort, { once: true });
    }

    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", (err) => {
      finish(new Error(`failed to execute ${bin}: ${err.message}`));
    });
    child.on("close", (code, signal) => {
      finish(null, {
        code: code ?? (signal ? 1 : 0),
        signal,
        stdout,
        stderr,
      });
    });
  });
}

export async function runVakhtaJson(args, options = {}) {
  const result = await runVakhta(args, options);
  if (result.code !== 0) {
    const detail =
      (result.stderr || result.stdout || "").trim() ||
      `exit code ${result.code}`;
    throw new Error(`vakhta ${args.join(" ")} failed: ${detail}`);
  }
  const text = result.stdout.trim();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch (err) {
    throw new Error(
      `vakhta ${args[0] ?? ""} returned invalid JSON: ${err.message}`,
    );
  }
}

export async function listSessions(options = {}) {
  const data = await runVakhtaJson(["sessions", "--json"], options);
  return Array.isArray(data) ? data : [];
}

export async function listRunners(options = {}) {
  const data = await runVakhtaJson(["runners", "--json"], options);
  return Array.isArray(data) ? data : [];
}

export async function createSession(params = {}, options = {}) {
  if (typeof options.rpc === "function" && !params.group && !params.facet) {
    const body = {};
    if (params.id) body.session_id = String(params.id);
    if (params.host) body.host_id = String(params.host);
    if (params.pin) body.pin_host = true;
    if (params.prompt) body.initial_prompt = String(params.prompt);
    if (Array.isArray(params.tags) && params.tags.length > 0) {
      body.tags = params.tags.filter(Boolean).map(String);
    }
    const created = await options.rpc(
      "POST",
      "/v1/sessions",
      body,
      options.timeoutMs,
    );
    const createdId = created?.session?.session_id;
    if (params.driverId && createdId) {
      const toolsNorm = String(params.driverTools || "remote")
        .trim()
        .toLowerCase();
      const ttlSecs = Math.max(5, Number(params.driverTtlSecs ?? 30));
      return options.rpc(
        "POST",
        `/v1/sessions/${encodeURIComponent(createdId)}/driver/acquire`,
        {
          driver_id: String(params.driverId),
          tool_locality: toolsNorm,
          lease_ttl_ms: ttlSecs * 1000,
          drain_timeout_ms: 5000,
          force: false,
        },
        options.timeoutMs,
      );
    }
    return created;
  }
  const args = ["new", "--json"];
  if (params.id) args.push("--id", params.id);
  if (params.host) args.push("--host", params.host);
  if (params.pin) args.push("--pin");
  if (params.group) args.push("--group", params.group);
  if (params.facet) args.push("--facet", params.facet);
  if (params.driverId) {
    args.push("--driver-id", String(params.driverId));
    if (params.driverTools)
      args.push("--driver-tools", String(params.driverTools));
    if (params.driverTtlSecs) {
      args.push("--driver-ttl-secs", String(params.driverTtlSecs));
    }
  }
  if (Array.isArray(params.tags)) {
    for (const tag of params.tags) {
      if (tag) args.push("--tag", String(tag));
    }
  }
  if (params.prompt) args.push(params.prompt);
  return runVakhtaJson(args, options);
}

export async function updateSessionTags(sessionId, params = {}, options = {}) {
  const args = ["tag", sessionId, "--json"];
  if (Array.isArray(params.add)) {
    for (const tag of params.add) {
      if (tag) args.push("--add", String(tag));
    }
  }
  if (Array.isArray(params.remove)) {
    for (const tag of params.remove) {
      if (tag) args.push("--remove", String(tag));
    }
  }
  if (Array.isArray(params.set)) {
    args.push("--set", params.set.join(","));
  }
  return runVakhtaJson(args, options);
}

export async function steerSession(
  sessionId,
  prompt,
  params = {},
  options = {},
) {
  const args = ["steer", sessionId, prompt];
  if (params.by) args.push("--by", params.by);
  if (params.requestId) args.push("--request-id", params.requestId);
  const result = await runVakhta(args, options);
  if (result.code !== 0) {
    const detail =
      (result.stderr || result.stdout || "").trim() ||
      `exit code ${result.code}`;
    throw new Error(`vakhta steer failed: ${detail}`);
  }
  return result.stdout.trim();
}

export async function pinSession(sessionId, host, params = {}, options = {}) {
  const args = ["pin", sessionId, host, "--json"];
  if (params.force) args.push("--force");
  if (params.reason) args.push("--reason", params.reason);
  return runVakhtaJson(args, options);
}

export async function unpinSession(sessionId, options = {}) {
  return runVakhtaJson(["unpin", sessionId, "--json"], options);
}

export async function removeSessions(sessionIds, options = {}) {
  return runVakhtaJson(["rm", ...sessionIds, "--json"], options);
}

export async function mintWatchUrl(params = {}, options = {}) {
  const args = ["watch-url", "--json"];
  if (params.ttl !== undefined) args.push("--ttl", String(params.ttl));
  if (params.sessionId) args.push(params.sessionId);
  return runVakhtaJson(args, options);
}

export async function runTabRequests(subArgs = [], options = {}) {
  const args = ["tab-requests", ...(subArgs.length > 0 ? subArgs : ["list"])];
  const result = await runVakhta(args, options);
  if (result.code !== 0) {
    const detail =
      (result.stderr || result.stdout || "").trim() ||
      `exit code ${result.code}`;
    throw new Error(`vakhta tab-requests failed: ${detail}`);
  }
  return result.stdout.trim();
}

/**
 * Spawn a live `vakhta attach --read-only --json` NDJSON event stream.
 */
export function spawnAttachStream(sessionId, options = {}) {
  const { env } = resolveVakhtaEnv(options.env ?? process.env, {
    envFile: options.envFile,
    homeDir: options.homeDir,
  });
  const bin = resolveVakhtaBin(env, options.bin);
  const args = ["attach", "--read-only", "--json"];
  if (options.sinceSeq !== undefined && options.sinceSeq > 0) {
    args.push("--since-seq", String(options.sinceSeq));
  }
  if (options.summaryOnly) {
    args.push("--summary-only");
  }
  args.push(sessionId);

  const child = spawn(bin, args, {
    env,
    cwd: options.cwd,
    stdio: ["ignore", "pipe", "pipe"],
  });

  let stdoutBuf = "";
  let stderrBuf = "";
  let stopped = false;

  const emitLine = (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const parsed = JSON.parse(trimmed);
      if (
        parsed &&
        typeof parsed === "object" &&
        typeof parsed.event === "string"
      ) {
        options.onEvent?.(parsed);
        return;
      }
    } catch {
      // Fall back to raw text line if connected to an older vakhta CLI without --json.
    }
    options.onEvent?.({ event: "raw", text: trimmed });
  };

  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");

  child.stdout.on("data", (chunk) => {
    stdoutBuf += chunk;
    let idx;
    while ((idx = stdoutBuf.indexOf("\n")) !== -1) {
      const line = stdoutBuf.slice(0, idx);
      stdoutBuf = stdoutBuf.slice(idx + 1);
      emitLine(line);
    }
  });

  child.stderr.on("data", (chunk) => {
    stderrBuf += chunk;
  });

  child.on("error", (err) => {
    if (!stopped) options.onError?.(err);
  });

  child.on("close", (code, signal) => {
    if (stdoutBuf.trim()) {
      emitLine(stdoutBuf);
      stdoutBuf = "";
    }
    options.onClose?.({
      code: code ?? 0,
      signal,
      stderr: stderrBuf.trim(),
      stopped,
    });
  });

  const stop = () => {
    if (stopped) return;
    stopped = true;
    if (!child.killed) {
      child.kill("SIGTERM");
      setTimeout(() => {
        if (!child.killed) child.kill("SIGKILL");
      }, 400).unref();
    }
  };

  return { child, stop };
}

export async function driverAcquire(sessionId, params = {}, options = {}) {
  const effectiveTimeoutMs = Math.max(
    options.timeoutMs ?? 30_000,
    ((params.drainTimeoutSecs ?? 15) + 15) * 1000,
  );
  if (typeof options.rpc === "function") {
    const ttlSecs = Math.max(5, Number(params.ttlSecs ?? 30));
    const drainSecs = Math.max(0, Number(params.drainTimeoutSecs ?? 15));
    return options.rpc(
      "POST",
      `/v1/sessions/${encodeURIComponent(sessionId)}/driver/acquire`,
      {
        driver_id: params.driverId,
        tool_locality: params.tools || "remote",
        lease_ttl_ms: ttlSecs * 1000,
        drain_timeout_ms: drainSecs * 1000,
        force: Boolean(params.force),
      },
      effectiveTimeoutMs,
    );
  }
  const args = ["driver", "acquire", sessionId, "--json"];
  if (params.driverId) args.push("--driver-id", params.driverId);
  if (params.tools) args.push("--tools", params.tools);
  if (params.ttlSecs !== undefined)
    args.push("--ttl-secs", String(params.ttlSecs));
  if (params.drainTimeoutSecs !== undefined) {
    args.push("--drain-timeout-secs", String(params.drainTimeoutSecs));
  }
  if (params.force) args.push("--force");
  return runVakhtaJson(args, {
    timeoutMs: effectiveTimeoutMs,
    ...options,
  });
}

export async function driverHeartbeat(sessionId, params = {}, options = {}) {
  if (typeof options.rpc === "function") {
    return options.rpc(
      "POST",
      `/v1/sessions/${encodeURIComponent(sessionId)}/driver/heartbeat`,
      {
        driver_id: params.driverId,
        epoch: Number(params.epoch),
        lease_ttl_ms:
          params.ttlSecs !== undefined
            ? Math.max(5, Number(params.ttlSecs)) * 1000
            : null,
        tool_locality: params.tools ?? null,
      },
      options.timeoutMs,
    );
  }
  const args = [
    "driver",
    "heartbeat",
    sessionId,
    "--driver-id",
    params.driverId,
    "--epoch",
    String(params.epoch),
  ];
  if (params.ttlSecs !== undefined)
    args.push("--ttl-secs", String(params.ttlSecs));
  if (params.tools) args.push("--tools", params.tools);
  return runVakhtaJson(args, options);
}

export async function driverCheckpoint(sessionId, params = {}, options = {}) {
  if (typeof options.rpc === "function") {
    const checkpointText = params.checkpointFile
      ? readFileSync(params.checkpointFile, "utf8")
      : null;
    return options.rpc(
      "POST",
      `/v1/sessions/${encodeURIComponent(sessionId)}/driver/checkpoint`,
      {
        driver_id: params.driverId,
        epoch: Number(params.epoch),
        checkpoint_text: checkpointText,
        summary: params.summary ?? null,
        model: params.model ?? null,
      },
      options.timeoutMs,
    );
  }
  const args = [
    "driver",
    "checkpoint",
    sessionId,
    "--driver-id",
    params.driverId,
    "--epoch",
    String(params.epoch),
    "--checkpoint-file",
    params.checkpointFile,
  ];
  if (params.summary) args.push("--summary", params.summary);
  if (params.model) args.push("--model", params.model);
  return runVakhtaJson(args, options);
}

export async function driverRelease(sessionId, params = {}, options = {}) {
  if (typeof options.rpc === "function") {
    const checkpointText = params.checkpointFile
      ? readFileSync(params.checkpointFile, "utf8")
      : null;
    return options.rpc(
      "POST",
      `/v1/sessions/${encodeURIComponent(sessionId)}/driver/release`,
      {
        driver_id: params.driverId,
        epoch: Number(params.epoch),
        checkpoint_text: checkpointText,
        summary: params.summary ?? null,
        resume_on_runner: Boolean(params.resumeOnRunner),
        continuation_prompt: params.continuationPrompt ?? null,
      },
      options.timeoutMs,
    );
  }
  const args = [
    "driver",
    "release",
    sessionId,
    "--driver-id",
    params.driverId,
    "--epoch",
    String(params.epoch),
  ];
  if (params.checkpointFile) {
    args.push("--checkpoint-file", params.checkpointFile);
  }
  if (params.summary) {
    args.push("--summary", params.summary);
  }
  if (params.resumeOnRunner) {
    args.push("--resume-on-runner");
  }
  if (params.continuationPrompt) {
    args.push("--continuation-prompt", params.continuationPrompt);
  }
  return runVakhtaJson(args, options);
}

export async function casPutFile(filePath, options = {}) {
  return runVakhtaJson(["cas", "put", filePath, "--json"], options);
}

export async function casGetToFile(digest, outPath, options = {}) {
  const result = await runVakhta(
    ["cas", "get", digest, "--out", outPath],
    options,
  );
  if (result.code !== 0) {
    const detail =
      (result.stderr || result.stdout || "").trim() ||
      `exit code ${result.code}`;
    throw new Error(`vakhta cas get ${digest} failed: ${detail}`);
  }
  return outPath;
}

/**
 * Spawn `vakhta llm-shim <sessionId> --json` and resolve once its readiness line arrives.
 */
export function spawnLlmShim(sessionId, options = {}) {
  const { env } = resolveVakhtaEnv(options.env ?? process.env, {
    envFile: options.envFile,
    homeDir: options.homeDir,
  });
  const bin = resolveVakhtaBin(env, options.bin);
  const args = ["llm-shim", sessionId, "--json"];
  if (options.bind) args.push("--bind", options.bind);

  const timeoutMs = options.timeoutMs ?? 15_000;
  const child = spawn(bin, args, {
    env,
    cwd: options.cwd,
    stdio: ["pipe", "pipe", "pipe"],
  });

  let stopped = false;
  let nextRpcId = 1;
  const pendingRpc = new Map();
  const rejectAllPendingRpc = (reason) => {
    for (const entry of pendingRpc.values()) {
      clearTimeout(entry.timer);
      entry.reject(new Error(reason));
    }
    pendingRpc.clear();
  };

  const callRpc = (method, path, body = undefined, reqTimeoutMs = 30_000) => {
    if (stopped) {
      return Promise.reject(new Error("vakhta llm-shim RPC is stopped"));
    }
    const id = nextRpcId++;
    const key = String(id);
    const effectiveTimeout = reqTimeoutMs ?? 30_000;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pendingRpc.delete(key);
        reject(
          new Error(
            `vakhta llm-shim RPC ${method} ${path} timed out after ${effectiveTimeout}ms`,
          ),
        );
      }, effectiveTimeout);
      timer.unref();
      pendingRpc.set(key, { resolve, reject, timer });
      try {
        const payload = { id, method, path };
        if (body !== undefined) payload.body = body;
        child.stdin.write(`${JSON.stringify(payload)}\n`);
      } catch (err) {
        pendingRpc.delete(key);
        clearTimeout(timer);
        reject(err);
      }
    });
  };

  const stop = () => {
    if (stopped) return;
    stopped = true;
    rejectAllPendingRpc("vakhta llm-shim stopped");
    try {
      child.stdin?.end();
    } catch {
      // Ignore closed pipe.
    }
    if (!child.killed) {
      child.kill("SIGTERM");
      setTimeout(() => {
        if (!child.killed) child.kill("SIGKILL");
      }, 400).unref();
    }
  };

  return new Promise((resolve, reject) => {
    let stdoutBuf = "";
    let stderrBuf = "";
    let settled = false;

    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) {
        stop();
        reject(err);
      } else {
        resolve(value);
      }
    };

    const timer = setTimeout(() => {
      finish(
        new Error(
          `vakhta llm-shim timed out after ${timeoutMs}ms${stderrBuf ? `: ${stderrBuf.trim()}` : ""}`,
        ),
      );
    }, timeoutMs);
    timer.unref();

    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");

    const dispatchRpcReply = (line) => {
      try {
        const msg = JSON.parse(line);
        const key =
          msg?.id !== undefined && msg?.id !== null ? String(msg.id) : null;
        if (!key || !pendingRpc.has(key)) return;
        const entry = pendingRpc.get(key);
        pendingRpc.delete(key);
        clearTimeout(entry.timer);
        if (msg.ok) {
          entry.resolve(msg.result);
        } else {
          entry.reject(new Error(msg.error || "vakhta llm-shim RPC failed"));
        }
      } catch {
        // Ignore malformed non-RPC output lines.
      }
    };

    child.stdout.on("data", (chunk) => {
      stdoutBuf += chunk;
      let nl;
      while ((nl = stdoutBuf.indexOf("\n")) !== -1) {
        const line = stdoutBuf.slice(0, nl).trim();
        stdoutBuf = stdoutBuf.slice(nl + 1);
        if (!line) continue;
        if (!settled) {
          try {
            const info = JSON.parse(line);
            finish(null, {
              info,
              child,
              stop,
              rpc: info?.rpc ? callRpc : null,
            });
          } catch (err) {
            finish(
              new Error(
                `vakhta llm-shim returned invalid JSON: ${err.message}`,
              ),
            );
            return;
          }
        } else {
          dispatchRpcReply(line);
        }
      }
    });

    child.stderr.on("data", (chunk) => {
      stderrBuf += chunk;
    });

    child.on("error", (err) => {
      rejectAllPendingRpc(`vakhta llm-shim process error: ${err.message}`);
      finish(new Error(`failed to execute ${bin} llm-shim: ${err.message}`));
    });

    child.on("close", (code, signal) => {
      const detail =
        stderrBuf.trim() || `exited (${code ?? signal ?? "unknown"})`;
      rejectAllPendingRpc(`vakhta llm-shim closed: ${detail}`);
      if (!settled) {
        finish(new Error(`vakhta llm-shim closed before ready: ${detail}`));
      } else if (!stopped) {
        options.onClose?.({ code, signal, stderr: stderrBuf.trim() });
      }
    });
  });
}

/**
 * Spawn `vakhta mcp <sessionId>` as a persistent stdio JSON-RPC 2.0 MCP client.
 * When `options.rpc` is supplied (from a warm `vakhta llm-shim --json` process),
 * route MCP JSON-RPC calls over that shared warm mTLS connection directly
 * without spawning a separate `vakhta mcp` process.
 */
export function spawnMcpBridge(sessionId, options = {}) {
  if (typeof options.rpc === "function") {
    const rpc = options.rpc;
    const mcpPath = `/v1/sessions/${encodeURIComponent(sessionId)}/mcp`;
    let nextId = 1;
    let stopped = false;
    return {
      child: null,
      request(method, params = {}, reqTimeoutMs = 315_000) {
        if (stopped) {
          return Promise.reject(new Error("vakhta mcp bridge is stopped"));
        }
        const id = nextId++;
        return rpc(
          "POST",
          mcpPath,
          { jsonrpc: "2.0", id, method, params },
          reqTimeoutMs,
        );
      },
      notify(method, params = {}) {
        if (stopped) return;
        void rpc(
          "POST",
          mcpPath,
          { jsonrpc: "2.0", method, params },
          10_000,
        ).catch(() => {});
      },
      stop() {
        stopped = true;
      },
    };
  }
  const { env } = resolveVakhtaEnv(options.env ?? process.env, {
    envFile: options.envFile,
    homeDir: options.homeDir,
  });
  const bin = resolveVakhtaBin(env, options.bin);
  const child = spawn(bin, ["mcp", sessionId], {
    env,
    cwd: options.cwd,
    stdio: ["pipe", "pipe", "pipe"],
  });

  let nextId = 1;
  let stdoutBuf = "";
  let stderrBuf = "";
  let stopped = false;
  const pending = new Map();

  const rejectAllPending = (reason) => {
    for (const entry of pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(new Error(reason));
    }
    pending.clear();
  };

  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");

  child.stdout.on("data", (chunk) => {
    stdoutBuf += chunk;
    let idx;
    while ((idx = stdoutBuf.indexOf("\n")) !== -1) {
      const line = stdoutBuf.slice(0, idx).trim();
      stdoutBuf = stdoutBuf.slice(idx + 1);
      if (!line) continue;
      try {
        const msg = JSON.parse(line);
        const key =
          msg?.id !== undefined && msg?.id !== null ? String(msg.id) : null;
        if (key && pending.has(key)) {
          const entry = pending.get(key);
          pending.delete(key);
          clearTimeout(entry.timer);
          entry.resolve(msg);
        }
      } catch {
        // Ignore malformed noise on stdout.
      }
    }
  });

  child.stderr.on("data", (chunk) => {
    stderrBuf += chunk;
  });

  child.on("error", (err) => {
    rejectAllPending(`vakhta mcp process error: ${err.message}`);
  });

  child.on("close", (code, signal) => {
    const detail = stderrBuf.trim() || `closed (${code ?? signal ?? "eof"})`;
    rejectAllPending(`vakhta mcp bridge closed: ${detail}`);
    if (!stopped) {
      options.onClose?.({ code, signal, stderr: stderrBuf.trim() });
    }
  });

  const request = (method, params = {}, reqTimeoutMs = 315_000) => {
    if (stopped) {
      return Promise.reject(new Error("vakhta mcp bridge is stopped"));
    }
    const id = nextId++;
    const key = String(id);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(key);
        reject(
          new Error(`vakhta mcp ${method} timed out after ${reqTimeoutMs}ms`),
        );
      }, reqTimeoutMs);
      timer.unref();

      pending.set(key, { resolve, reject, timer });
      try {
        const line = JSON.stringify({
          jsonrpc: "2.0",
          id,
          method,
          params,
        });
        child.stdin.write(`${line}\n`);
      } catch (err) {
        pending.delete(key);
        clearTimeout(timer);
        reject(err);
      }
    });
  };

  const notify = (method, params = {}) => {
    if (stopped) return;
    try {
      child.stdin.write(
        `${JSON.stringify({ jsonrpc: "2.0", method, params })}\n`,
      );
    } catch {
      // Ignore write to closing stdin.
    }
  };

  const stop = () => {
    if (stopped) return;
    stopped = true;
    rejectAllPending("vakhta mcp bridge stopped");
    try {
      child.stdin?.end();
    } catch {
      // Ignore closed pipe.
    }
    if (!child.killed) {
      child.kill("SIGTERM");
      setTimeout(() => {
        if (!child.killed) child.kill("SIGKILL");
      }, 400).unref();
    }
  };

  return { child, request, notify, stop };
}
