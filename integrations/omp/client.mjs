import { spawn } from "node:child_process";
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
  const args = ["new", "--json"];
  if (params.id) args.push("--id", params.id);
  if (params.host) args.push("--host", params.host);
  if (params.pin) args.push("--pin");
  if (params.group) args.push("--group", params.group);
  if (params.facet) args.push("--facet", params.facet);
  if (params.prompt) args.push(params.prompt);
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
