import assert from "node:assert/strict";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it } from "node:test";
import {
  parseAttachDefaultToolsToml,
  parseEnvShellFile,
  resolveDefaultToolsLocality,
  resolveVakhtaEnv,
} from "../env.mjs";
import {
  extractBlobSha256Digests,
  writeDriverCheckpointFile,
} from "../driver.mjs";
import vakhtaExtension, {
  BELOW_WIDGET_KEY,
  CUSTOM_MESSAGE_TYPE,
  STATUS_KEY,
  WIDGET_KEY,
  isDriverLeaseConflictError,
  tokenizeArgs,
} from "../index.mjs";
import {
  buildNativeOmpSessionLines,
  parseLegacyPsiTurnTranscript,
} from "../session-mirror.mjs";
import {
  SPINNER_FRAMES,
  WIDGET_SPACER_LINE,
  applyStreamEvent,
  createAttachedState,
  renderBelowEditorLines,
  renderStatusText,
  renderWidgetLines,
} from "../stream-state.mjs";

function waitFor(predicate, timeoutMs = 4000) {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const tick = () => {
      if (predicate()) return resolve();
      if (Date.now() - start > timeoutMs) {
        return reject(new Error("timed out waiting for condition"));
      }
      setTimeout(tick, 20);
    };
    tick();
  });
}

function createMockVakhtaBin(dir, logPath) {
  const scriptPath = join(dir, "mock-vakhta");
  const script = `#!${process.execPath}
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";

const args = process.argv.slice(2);
appendFileSync(${JSON.stringify(logPath)}, JSON.stringify({ args, server: process.env.VAKHTA_SERVER_URL || null }) + "\\n");

const casDir = ${JSON.stringify(join(dir, "mock-cas"))};
mkdirSync(casDir, { recursive: true });
const cmd = args[0];

if (cmd === "sessions") {
  console.log(JSON.stringify([
    {
      classification: { group: "ops", facet: "fleet", description: "Check uz801 cluster" },
      session: {
        session_id: "sess-alpha",
        host_id: "uz801-0",
        pinned_host_id: "uz801-0",
        epoch: 1,
        status: "active",
        next_seq: 12,
        deltas: [
          {
            session_id: "sess-alpha",
            epoch: 1,
            seq: 11,
            kind: "turn_digest",
            summary: "Cluster healthy",
            payload: { host_id: "uz801-0", exit_code: 0 },
            timestamp_ms: 1700000000000
          }
        ]
      }
    },
    {
      classification: { group: "dev", facet: "general", description: "Build plugin" },
      session: {
        session_id: "sess-beta",
        host_id: "uz801-1",
        pinned_host_id: null,
        epoch: 2,
        status: "active",
        next_seq: 4,
        deltas: []
      }
    }
  ]));
  process.exit(0);
}

if (cmd === "runners") {
  console.log(JSON.stringify([
    { host_id: "uz801-0", alive: true, active_sessions: ["sess-alpha"], max_concurrency: 4, capabilities: ["pty", "steer"] },
    { host_id: "uz801-1", alive: true, active_sessions: [], max_concurrency: 4, capabilities: ["pty", "steer"] }
  ]));
  process.exit(0);
}

if (cmd === "new") {
  console.log(JSON.stringify({ session: { session_id: "sess-created-1", host_id: "uz801-0", epoch: 1, status: "active", next_seq: 1 } }));
  process.exit(0);
}

if (cmd === "steer") {
  console.log("steered " + args[1]);
  process.exit(0);
}

if (cmd === "pin" || cmd === "unpin" || cmd === "rm") {
  console.log(JSON.stringify({ ok: true }));
  process.exit(0);
}

if (cmd === "tag") {
  const sessionId = args[1];
  const tags = new Set(["initial"]);
  for (let i = 2; i < args.length; i += 1) {
    if (args[i] === "--add" && args[i + 1]) tags.add(args[++i]);
    else if (args[i] === "--remove" && args[i + 1]) tags.delete(args[++i]);
    else if (args[i] === "--set" && args[i + 1] !== undefined) {
      tags.clear();
      for (const t of args[++i].split(",").map((x) => x.trim()).filter(Boolean)) {
        tags.add(t);
      }
    }
  }
  console.log(JSON.stringify({
    session: { session_id: sessionId, tags: Array.from(tags) },
    applied_tag_shares: tags.has("shared") ? [{ tag: "shared" }] : [],
  }));
  process.exit(0);
}

if (cmd === "cas") {
  const sub = args[1];
  if (sub === "put") {
    const filePath = args[2];
    const bytes = readFileSync(filePath);
    const digest = createHash("sha256").update(bytes).digest("hex");
    writeFileSync(join(casDir, digest), bytes);
    console.log(JSON.stringify({ digest, blob_ref: "blob:sha256:" + digest, size: bytes.length }));
    process.exit(0);
  }
  if (sub === "get") {
    const digest = args[2];
    const outIdx = args.indexOf("--out") !== -1 ? args.indexOf("--out") : args.indexOf("-o");
    const src = join(casDir, digest);
    const bytes = existsSync(src) ? readFileSync(src) : Buffer.from("mock-png-bytes");
    if (outIdx !== -1 && args[outIdx + 1]) {
      mkdirSync(dirname(args[outIdx + 1]), { recursive: true });
      writeFileSync(args[outIdx + 1], bytes);
    } else {
      process.stdout.write(bytes);
    }
    process.exit(0);
  }
}

if (cmd === "driver") {
  const sub = args[1];
  const sessionId = args[2];
  if (sub === "acquire") {
    const seedBlob = "a".repeat(64);
    const ckpt = [
      JSON.stringify({ type: "session", version: 3, id: "vakhta-" + sessionId, timestamp: "2026-12-08T12:00:00.000Z" }),
      JSON.stringify({ type: "message", id: "m1", parentId: null, timestamp: "2026-12-08T12:00:01.000Z", message: { role: "user", content: [{ type: "image", data: "blob:sha256:" + seedBlob, mimeType: "image/png" }, { type: "text", text: "Inspect this screenshot" }] } }),
      ""
    ].join("\\n");
    console.log(JSON.stringify({
      session: { session_id: sessionId, host_id: "uz801-0", pinned_host_id: "uz801-0", epoch: 3, status: "active", preferred_model: "anthropic/claude-opus-5-5" },
      lease: { driver_id: "omp-test", epoch: 3, tool_locality: "remote" },
      checkpoint_text: ckpt,
      preferred_model: "anthropic/claude-opus-5-5"
    }));
    process.exit(0);
  }
  if (sub === "heartbeat" || sub === "checkpoint" || sub === "release") {
    console.log(JSON.stringify({ ok: true, sub, session_id: sessionId }));
    process.exit(0);
  }
}

if (cmd === "llm-shim") {
  const sessionId = args[1];
  console.log(JSON.stringify({
    bind_addr: "127.0.0.1:41234",
    port: 41234,
    local_token: "vakhta-local-mock",
    session_id: sessionId,
    routes: [
      {
        name: "claude-pro-max",
        protocol: "anthropic",
        base_url: "http://127.0.0.1:41234/s/" + sessionId + "/r/claude-pro-max",
        models: ["claude-opus-5-5", "claude-sonnet-5-5"]
      }
    ]
  }));
  process.stdin.resume();
  process.stdin.on("end", () => process.exit(0));
  process.on("SIGTERM", () => process.exit(0));
}

if (cmd === "mcp") {
  let buf = "";
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (chunk) => {
    buf += chunk;
    let idx;
    while ((idx = buf.indexOf("\\n")) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      const req = JSON.parse(line);
      if (req.id === undefined) continue;
      if (req.method === "initialize") {
        console.log(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { protocolVersion: "2024-11-05", capabilities: { tools: {} } } }));
      } else if (req.method === "tools/list") {
        console.log(JSON.stringify({
          jsonrpc: "2.0",
          id: req.id,
          result: {
            tools: [
              { name: "host_exec", description: "Run shell command on uz801-0", inputSchema: { type: "object", properties: { command: { type: "string" } }, required: ["command"] } },
              { name: "host_fs_read", description: "Read file on uz801-0", inputSchema: { type: "object", properties: { path: { type: "string" } }, required: ["path"] } }
            ]
          }
        }));
      } else if (req.method === "tools/call") {
        console.log(JSON.stringify({
          jsonrpc: "2.0",
          id: req.id,
          result: {
            content: [{ type: "text", text: "remote:" + req.params.name + ":" + JSON.stringify(req.params.arguments) }]
          }
        }));
      }
    }
  });
  process.stdin.on("end", () => process.exit(0));
  process.on("SIGTERM", () => process.exit(0));
}

if (cmd === "attach") {
  const sessionId = args[args.length - 1];
  console.log(JSON.stringify({ event: "connected", session_id: sessionId, read_only: true, since_seq: 0 }));
  console.log(JSON.stringify({
    event: "stream_chunk",
    chunk: {
      session_id: sessionId,
      epoch: 1,
      request_id: "req-1",
      kind: "thinking_delta",
      text: "Inspecting remote state",
      timestamp_ms: 1700000000010
    }
  }));
  console.log(JSON.stringify({
    event: "stream_chunk",
    chunk: {
      session_id: sessionId,
      epoch: 1,
      request_id: "req-1",
      kind: "tool_call_delta",
      tool_call_id: "tc-1",
      tool_name: "bash",
      text: "{\\"command\\":\\"uname -a\\"}",
      payload: null,
      timestamp_ms: 1700000000020
    }
  }));
  console.log(JSON.stringify({
    event: "stream_chunk",
    chunk: {
      session_id: sessionId,
      epoch: 1,
      request_id: "req-1",
      kind: "tool_output_delta",
      tool_call_id: "tc-1",
      tool_name: "bash",
      text: "Linux uz801-0 aarch64",
      payload: null,
      timestamp_ms: 1700000000030
    }
  }));
  console.log(JSON.stringify({
    event: "stream_chunk",
    chunk: {
      session_id: sessionId,
      epoch: 1,
      request_id: "req-1",
      kind: "assistant_text_delta",
      text: "Streaming answer for " + sessionId,
      payload: null,
      timestamp_ms: 1700000000040
    }
  }));
  setTimeout(() => {
    console.log(JSON.stringify({
      event: "delta",
      delta: {
        session_id: sessionId,
        epoch: 1,
        seq: 12,
        kind: "turn_digest",
        summary: "Short summary",
        payload: { request_id: "req-1", host_id: "uz801-0", model: "claude-sonnet", exit_code: 0 },
        timestamp_ms: 1700000000050
      },
      cas_output: "Full CAS response for " + sessionId
    }));
  }, 50);
  // Keep stream open until terminated by detach/switch.
  const keepAlive = setInterval(() => {}, 1000);
  process.on("SIGTERM", () => {
    clearInterval(keepAlive);
    process.exit(0);
  });
}
`;
  writeFileSync(scriptPath, script, "utf8");
  chmodSync(scriptPath, 0o755);
  return scriptPath;
}

function createHarness() {
  const commands = new Map();
  const tools = new Map();
  const handlers = new Map();
  const messages = [];
  const notifications = [];
  const statuses = new Map();
  const widgets = new Map();
  let selectChoice = undefined;

  const pi = {
    registerCommand(name, def) {
      commands.set(name, def);
    },
    registerTool(def) {
      tools.set(def.name, def);
    },
    on(event, handler) {
      if (!handlers.has(event)) handlers.set(event, []);
      handlers.get(event).push(handler);
    },
    sendMessage(msg, opts) {
      messages.push({ msg, opts });
    },
  };

  const ctx = {
    hasUI: true,
    ui: {
      setStatus(key, text) {
        if (text === undefined) statuses.delete(key);
        else statuses.set(key, text);
      },
      setWidget(key, content) {
        if (content === undefined) widgets.delete(key);
        else widgets.set(key, content);
      },
      notify(message, type) {
        notifications.push({ message, type });
      },
      async select(_title, items) {
        return typeof selectChoice === "function"
          ? selectChoice(items)
          : selectChoice;
      },
    },
  };

  const emit = async (eventName, payload) => {
    let last;
    for (const h of handlers.get(eventName) ?? []) {
      last = await h(payload, ctx);
    }
    return last;
  };

  return {
    pi,
    ctx,
    commands,
    tools,
    messages,
    notifications,
    statuses,
    widgets,
    emit,
    setSelectChoice(v) {
      selectChoice = v;
    },
  };
}

describe("package.json manifest", () => {
  it("lists every non-test .mjs file in integrations/omp/ in package.json files", () => {
    const ompDir = join(dirname(fileURLToPath(import.meta.url)), "..");
    const pkg = JSON.parse(readFileSync(join(ompDir, "package.json"), "utf8"));
    const listed = new Set(pkg.files ?? []);
    const mjsFiles = readdirSync(ompDir)
      .filter((name) => name.endsWith(".mjs") && !name.endsWith(".test.mjs"))
      .sort();
    assert.ok(mjsFiles.length > 0, "expected at least one .mjs file");
    for (const file of mjsFiles) {
      assert.ok(listed.has(file), `package.json files must include ${file}`);
    }
  });
});

describe("env.mjs", () => {
  it("parses export lines and loads local vakhta env file when VAKHTA_SERVER_URL is unset", () => {
    const parsed = parseEnvShellFile(
      [
        "# comment",
        'export VAKHTA_SERVER_URL="https://127.0.0.1:8443"',
        "export VAKHTA_TLS_CA='$HOME/ca.pem'",
        'export VAKHTA_TLS_CERT="$HOME/client.pem"',
      ].join("\n"),
      "/home/testuser",
    );
    assert.equal(parsed.VAKHTA_SERVER_URL, "https://127.0.0.1:8443");
    assert.equal(parsed.VAKHTA_TLS_CA, "$HOME/ca.pem");
    assert.equal(parsed.VAKHTA_TLS_CERT, "/home/testuser/client.pem");

    const dir = mkdtempSync(join(tmpdir(), "vakhta-env-"));
    try {
      const envPath = join(dir, "env.sh");
      writeFileSync(
        envPath,
        'export VAKHTA_SERVER_URL="https://10.0.0.1:8443"\n',
        "utf8",
      );

      const loaded = resolveVakhtaEnv(
        { HOME: dir },
        { envFile: envPath, homeDir: dir },
      );
      assert.equal(loaded.loadedFromFile, true);
      assert.equal(loaded.env.VAKHTA_SERVER_URL, "https://10.0.0.1:8443");

      const overridden = resolveVakhtaEnv(
        { HOME: dir, VAKHTA_SERVER_URL: "https://override:9443" },
        { homeDir: dir },
      );
      assert.equal(overridden.loadedFromFile, false);
      assert.equal(overridden.env.VAKHTA_SERVER_URL, "https://override:9443");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("stream-state.mjs", () => {
  it("coalesces streaming chunks into widget lines and clears in-flight state on turn_digest", () => {
    const state = createAttachedState(
      {
        session: {
          session_id: "sess-1",
          host_id: "uz801-0",
          pinned_host_id: "uz801-0",
          epoch: 1,
          status: "active",
        },
      },
      { readOnly: false },
    );

    applyStreamEvent(state, { event: "connected" });
    assert.match(renderStatusText(state), /vakhta ● sess-1 \(uz801-0 pinned\)/);

    applyStreamEvent(state, {
      event: "stream_chunk",
      chunk: {
        request_id: "r1",
        kind: "tool_call_delta",
        tool_call_id: "t1",
        tool_name: "read",
        text: '{"path":"a.rs"}',
      },
    });
    applyStreamEvent(state, {
      event: "stream_chunk",
      chunk: { request_id: "r1", kind: "assistant_text_delta", text: "Hello " },
    });
    applyStreamEvent(state, {
      event: "stream_chunk",
      chunk: { request_id: "r1", kind: "assistant_text_delta", text: "world" },
    });

    const lines = renderWidgetLines(state);
    assert.ok(lines.some((l) => l.includes("▸ read(")));
    assert.ok(lines.some((l) => l.includes("Hello world")));

    const { card } = applyStreamEvent(state, {
      event: "delta",
      delta: {
        session_id: "sess-1",
        epoch: 1,
        seq: 5,
        kind: "turn_digest",
        summary: "Hello world",
        payload: { request_id: "r1", host_id: "uz801-0", exit_code: 0 },
      },
      cas_output: "Hello world (full)",
    });
    assert.equal(state.inFlight, null);
    assert.equal(state.lastSeq, 5);
    assert.ok(card);
    assert.match(card.content, /Hello world \(full\)/);
  });
});

describe("vakhta omp extension lifecycle", () => {
  it("supports attach, live streaming, prompt steering, read-only guard, switch, detach, and context filtering", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vakhta-omp-test-"));
    const logPath = join(dir, "invocations.jsonl");
    const mockBin = createMockVakhtaBin(dir, logPath);
    const harness = createHarness();

    try {
      vakhtaExtension(harness.pi, {
        bin: mockBin,
        env: {
          PATH: process.env.PATH,
          VAKHTA_SERVER_URL: "https://mock.local:8443",
        },
        homeDir: dir,
        reconnectBaseDelayMs: 50,
      });

      assert.deepEqual(tokenizeArgs('new --host uz801-0 "hello world"'), [
        "new",
        "--host",
        "uz801-0",
        "hello world",
      ]);

      await harness.emit("session_start", {});

      // 1. Before attaching, normal input passes through to local omp.
      const detachedInput = await harness.emit("input", {
        type: "input",
        text: "local prompt",
        source: "interactive",
      });
      assert.equal(detachedInput, undefined);

      // 2. Attach to sess-alpha via /vakhta attach.
      const vakhtaCmd = harness.commands.get("vakhta");
      await vakhtaCmd.handler("attach sess-alpha", harness.ctx);

      // Wait until live chunks and turn_digest delta arrive from mock attach stream.
      await waitFor(() =>
        harness.messages.some((m) =>
          String(m.msg.content).includes("Full CAS response for sess-alpha"),
        ),
      );
      assert.match(harness.statuses.get(STATUS_KEY), /sess-alpha/);
      assert.ok(Array.isArray(harness.widgets.get(WIDGET_KEY)));

      // 3. Slash commands remain local while attached.
      const slashRes = await harness.emit("input", {
        type: "input",
        text: "/help",
        source: "interactive",
      });
      assert.equal(slashRes, undefined);

      // 4. Plain prompt while attached is intercepted and forwarded to `vakhta steer sess-alpha`.
      const steerRes = await harness.emit("input", {
        type: "input",
        text: "Check memory usage",
        source: "interactive",
      });
      assert.deepEqual(steerRes, { handled: true });

      // 5. Switch to sess-beta in read-only mode.
      await vakhtaCmd.handler("switch sess-beta --ro", harness.ctx);
      await waitFor(() =>
        harness.messages.some((m) =>
          String(m.msg.content).includes("Full CAS response for sess-beta"),
        ),
      );
      assert.match(harness.statuses.get(STATUS_KEY), /sess-beta.*\[RO\]/);

      // Plain prompt in read-only mode is blocked from steering and from local LLM.
      const roRes = await harness.emit("input", {
        type: "input",
        text: "Should not steer",
        source: "interactive",
      });
      assert.deepEqual(roRes, { handled: true });

      // 6. Detach cleans up status, widget, and restores local input pass-through.
      const vdetachCmd = harness.commands.get("vdetach");
      await vdetachCmd.handler("", harness.ctx);
      assert.equal(harness.statuses.has(STATUS_KEY), false);
      assert.equal(harness.widgets.has(WIDGET_KEY), false);

      const postDetachInput = await harness.emit("input", {
        type: "input",
        text: "Back to local omp",
        source: "interactive",
      });
      assert.equal(postDetachInput, undefined);

      // 7. Context filter strips vakhta-event custom cards from local LLM context.
      const ctxFiltered = await harness.emit("context", {
        type: "context",
        messages: [
          { role: "user", content: "hi" },
          {
            role: "custom",
            customType: CUSTOM_MESSAGE_TYPE,
            content: "remote stream",
          },
          { role: "assistant", content: "hello" },
        ],
      });
      assert.equal(ctxFiltered.messages.length, 2);

      // 8. Interactive picker via /vattach with no args selects sess-alpha.
      harness.setSelectChoice((items) =>
        items.find((i) => i.includes("sess-alpha")),
      );
      const vattachCmd = harness.commands.get("vattach");
      await vattachCmd.handler("", harness.ctx);
      await waitFor(() =>
        harness.statuses.get(STATUS_KEY)?.includes("sess-alpha"),
      );

      // 9. LLM tool works for runners, tail, and tag; /vakhta tag slash command works too.
      const tool = harness.tools.get("vakhta");
      const runnersOut = await tool.execute("call-1", { action: "runners" });
      assert.match(runnersOut.content[0].text, /uz801-0/);
      const tailOut = await tool.execute("call-2", {
        action: "tail",
        session_id: "sess-alpha",
      });
      assert.match(tailOut.content[0].text, /Cluster healthy/);

      const tagToolOut = await tool.execute("call-3", {
        action: "tag",
        session_id: "sess-alpha",
        add_tags: ["shared", "prod"],
        remove_tags: ["initial"],
      });
      assert.match(
        tagToolOut.content[0].text,
        /Tags for sess-alpha: \[shared, prod\]/,
      );
      assert.match(tagToolOut.content[0].text, /1 default share\(s\) active/);
      assert.deepEqual(tagToolOut.details, {
        sessionId: "sess-alpha",
        tags: ["shared", "prod"],
        appliedTagShares: 1,
      });

      const tagSetToolOut = await tool.execute("call-4", {
        action: "tag",
        session_id: "sess-alpha",
        set_tags: ["ops", "fleet"],
      });
      assert.match(
        tagSetToolOut.content[0].text,
        /Tags for sess-alpha: \[ops, fleet\]/,
      );

      await vakhtaCmd.handler(
        "tag sess-alpha --add shared --remove initial",
        harness.ctx,
      );
      assert.ok(
        harness.notifications.some(
          (n) =>
            n.type === "info" &&
            n.message.includes("Tags for sess-alpha: [shared]") &&
            n.message.includes("1 default share(s) active"),
        ),
      );

      // 10. Shutdown cleanly stops any active attach stream.
      await harness.emit("session_shutdown", {});

      // Verify exact CLI invocations recorded.
      const calls = readFileSync(logPath, "utf8")
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l));
      assert.ok(
        calls.some(
          (c) =>
            c.args[0] === "steer" &&
            c.args[1] === "sess-alpha" &&
            c.args[2] === "Check memory usage",
        ),
      );
      assert.equal(
        calls.some(
          (c) => c.args[0] === "steer" && c.args[2] === "Should not steer",
        ),
        false,
      );
      assert.ok(
        calls.some(
          (c) =>
            c.args[0] === "attach" &&
            c.args.includes("--json") &&
            c.args.includes("sess-alpha"),
        ),
      );
      assert.ok(
        calls.some(
          (c) =>
            c.args[0] === "attach" &&
            c.args.includes("--json") &&
            c.args.includes("sess-beta"),
        ),
      );
    } finally {
      await harness.emit("session_shutdown", {});
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("mirrors full history into native omp v3 session JSONL via switchSession and restores local session on detach", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vakhta-omp-native-"));
    const logPath = join(dir, "invocations.jsonl");
    const mockBin = createMockVakhtaBin(dir, logPath);
    const harness = createHarness();
    const switchedPaths = [];
    let editorDraft = "draft in progress";
    let currentSessionFile = join(dir, "local-session.jsonl");
    writeFileSync(
      currentSessionFile,
      '{"type":"session","version":3,"id":"local"}\n',
      "utf8",
    );

    harness.ctx.cwd = dir;
    harness.ctx.sessionManager = {
      getSessionFile: () => currentSessionFile,
    };
    harness.ctx.ui.getEditorText = () => editorDraft;
    harness.ctx.ui.setEditorText = (t) => {
      editorDraft = t;
    };
    harness.ctx.switchSession = async (path) => {
      switchedPaths.push(path);
      currentSessionFile = path;
      await harness.emit("session_switch", { type: "session_switch" });
      return { cancelled: false };
    };

    try {
      const built = buildNativeOmpSessionLines(
        "sess-unit",
        {
          session: {
            session_id: "sess-unit",
            host_id: "uz801-0",
            pinned_host_id: "uz801-0",
          },
        },
        [
          {
            delta: {
              seq: 1,
              kind: "steering_applied",
              payload: { prompt: "Check uptime" },
              timestamp_ms: 1700000000000,
            },
            casOutput: null,
          },
          {
            delta: {
              seq: 2,
              kind: "tool_call",
              payload: {
                request_id: "req-structured",
                tool: "bash",
                tool_call_id: "tc-1",
                input: { command: "uptime" },
              },
              timestamp_ms: 1700000000100,
            },
            casOutput: null,
          },
          {
            delta: {
              seq: 3,
              kind: "tool_result",
              payload: {
                request_id: "req-structured",
                tool: "bash",
                tool_call_id: "tc-1",
                is_error: false,
              },
              timestamp_ms: 1700000000200,
            },
            casOutput: "up 2 days",
          },
          {
            delta: {
              seq: 4,
              kind: "turn_digest",
              summary: "Short",
              payload: {
                request_id: "req-structured",
                model: "claude-sonnet-5-5",
                exit_code: 0,
              },
              timestamp_ms: 1700000000300,
            },
            casOutput: "System has been up 2 days.",
          },
        ],
      );
      assert.equal(built.messageCount, 4);
      const parsedEntries = built.lines.map((l) => JSON.parse(l));
      assert.equal(parsedEntries[0].type, "session");
      assert.equal(parsedEntries[0].version, 3);
      assert.equal(parsedEntries[1].message.role, "user");
      assert.equal(parsedEntries[2].message.role, "assistant");
      assert.equal(parsedEntries[2].message.content[0].type, "toolCall");
      assert.equal(parsedEntries[2].message.content[0].name, "bash");
      assert.deepEqual(parsedEntries[2].message.content[0].arguments, {
        command: "uptime",
      });
      assert.equal(parsedEntries[3].message.role, "toolResult");
      assert.equal(parsedEntries[4].message.role, "assistant");
      assert.equal(
        parsedEntries[4].message.content[0].text,
        "System has been up 2 days.",
      );

      const legacySegments = parseLegacyPsiTurnTranscript(
        [
          "$ grep -o 'model' /run/vakhta/sessions/s1.jsonl |",
          "tail -5",
          "",
          '  53 "model":"claude-sonnet-5-5"',
          "Took 0.0s",
          "",
          "$ ls /nope",
          "",
          "ls: /nope: No such file",
          "Command exited with code 1",
          "Took 0.1s",
          "",
          "The switch did not take effect.",
        ].join("\n"),
      );
      assert.equal(legacySegments.length, 3);
      assert.equal(legacySegments[0].kind, "tool");
      assert.equal(
        legacySegments[0].command,
        "grep -o 'model' /run/vakhta/sessions/s1.jsonl | tail -5",
      );
      assert.equal(legacySegments[0].isError, false);
      assert.equal(legacySegments[1].kind, "tool");
      assert.equal(legacySegments[1].isError, true);
      assert.equal(legacySegments[2].kind, "text");
      assert.equal(legacySegments[2].text, "The switch did not take effect.");

      // In-flight running tool_call (no tool_result yet) and streaming thinking/text
      // render directly into the native session mirror with zero above-editor widget.
      const liveBuilt = buildNativeOmpSessionLines(
        "sess-live",
        { session: { session_id: "sess-live", host_id: "uz801-0" } },
        [
          {
            delta: {
              seq: 1,
              kind: "tool_call",
              payload: {
                tool: "bash",
                tool_call_id: "tc-run",
                input: { command: "sleep 1" },
              },
              timestamp_ms: 1700000000100,
            },
            casOutput: null,
          },
        ],
        {
          inFlight: {
            thinking: "Checking host",
            text: "Halfway through streaming...",
            done: false,
          },
        },
      );
      const liveEntries = liveBuilt.lines.map((l) => JSON.parse(l));
      assert.equal(liveEntries[2].message.role, "toolResult");
      assert.equal(liveEntries[2].message.content[0].text, "Running…");
      assert.equal(liveEntries[3].message.role, "assistant");
      assert.equal(liveEntries[3].message.content[0].type, "thinking");
      assert.equal(
        liveEntries[3].message.content[1].text,
        "Halfway through streaming...",
      );
      const idleNativeState = createAttachedState({
        session: { session_id: "sess-live", host_id: "uz801-0" },
      });
      idleNativeState.connected = true;
      assert.deepEqual(
        renderWidgetLines(idleNativeState, { nativeMode: true }),
        [WIDGET_SPACER_LINE],
      );
      assert.deepEqual(
        renderBelowEditorLines(idleNativeState, { nativeMode: true }),
        [WIDGET_SPACER_LINE, "vakhta ● sess-live (uz801-0)"],
      );

      // Active native state shows compact animated spinner + active tool name + spacer, never raw JSON args.
      const activeNativeState = createAttachedState({
        session: { session_id: "sess-live", host_id: "uz801-0" },
      });
      activeNativeState.connected = true;
      activeNativeState.activityStartedAt = 1_000;
      applyStreamEvent(activeNativeState, {
        event: "stream_chunk",
        chunk: {
          request_id: "r-spin",
          kind: "tool_call",
          tool_call_id: "tc-spin",
          tool_name: "bash",
          arguments: { command: "secret-raw-json-should-not-appear" },
        },
      });
      const activeWidget = renderWidgetLines(activeNativeState, {
        nativeMode: true,
        spinnerFrame: 2,
        nowMs: 5_200,
      });
      assert.deepEqual(activeWidget, [
        `  ${SPINNER_FRAMES[2]} vakhta · running bash… (4s)`,
        WIDGET_SPACER_LINE,
      ]);
      assert.ok(!activeWidget.join("\n").includes("secret-raw-json"));
      assert.equal(
        renderStatusText(activeNativeState, {
          spinnerFrame: 2,
          nowMs: 5_200,
        }),
        `vakhta ${SPINNER_FRAMES[2]} sess-live (uz801-0) · running bash… (4s)`,
      );

      vakhtaExtension(harness.pi, {
        bin: mockBin,
        env: {
          PATH: process.env.PATH,
          VAKHTA_SERVER_URL: "https://mock.local:8443",
        },
        homeDir: dir,
        mirrorDir: join(dir, "mirrors"),
        hydrationDebounceMs: 25,
      });

      await harness.emit("session_start", {});
      const vakhtaCmd = harness.commands.get("vakhta");
      await vakhtaCmd.handler("attach sess-alpha --ro", harness.ctx);

      await waitFor(() => {
        const latest = switchedPaths[switchedPaths.length - 1];
        return (
          latest &&
          readFileSync(latest, "utf8").includes(
            "Full CAS response for sess-alpha",
          )
        );
      });
      assert.equal(harness.messages.length, 0);
      assert.equal(editorDraft, "draft in progress");

      await vakhtaCmd.handler("switch sess-beta --ro", harness.ctx);
      await waitFor(() => {
        const latest = switchedPaths[switchedPaths.length - 1];
        return (
          latest &&
          readFileSync(latest, "utf8").includes(
            "Full CAS response for sess-beta",
          )
        );
      });

      await vakhtaCmd.handler("detach", harness.ctx);
      assert.equal(harness.widgets.has(WIDGET_KEY), false);
      assert.equal(harness.widgets.has(BELOW_WIDGET_KEY), false);
      assert.equal(
        switchedPaths[switchedPaths.length - 1],
        join(dir, "local-session.jsonl"),
      );
      assert.equal(harness.statuses.has(STATUS_KEY), false);
    } finally {
      await harness.emit("session_shutdown", {});
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("executes full exclusive driver takeover with LLM shim, CAS blob sync, remote MCP tools, live tool toggle, and clean detach", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vakhta-omp-driver-"));
    const logPath = join(dir, "invocations.jsonl");
    const mockBin = createMockVakhtaBin(dir, logPath);
    const harness = createHarness();
    const switchedPaths = [];
    const registeredProviders = new Map();
    const unregisteredProviders = [];
    let activeTools = ["bash", "read", "write", "vakhta"];
    let currentModel = { provider: "google", id: "gemini-4-carbon" };
    let currentSessionFile = join(dir, "local-session.jsonl");
    writeFileSync(
      currentSessionFile,
      '{"type":"session","version":3,"id":"local"}\n',
      "utf8",
    );

    // Config precedence check for attach.default_tools
    assert.equal(
      parseAttachDefaultToolsToml('[attach]\ndefault_tools = "local"\n'),
      "local",
    );
    assert.equal(
      resolveDefaultToolsLocality(undefined, { VAKHTA_ATTACH_TOOLS: "local" }),
      "local",
    );
    assert.equal(
      resolveDefaultToolsLocality("remote", { VAKHTA_ATTACH_TOOLS: "local" }),
      "remote",
    );

    // Wire full omp ExtensionAPI runtime capabilities into harness
    harness.pi.registerProvider = (name, config) => {
      registeredProviders.set(name, config);
    };
    harness.pi.unregisterProvider = (name) => {
      unregisteredProviders.push(name);
      registeredProviders.delete(name);
    };
    harness.pi.setModel = async (model) => {
      currentModel = model;
      harness.ctx.model = model;
      return true;
    };
    harness.pi.getActiveTools = () => [...activeTools];
    harness.pi.setActiveTools = async (next) => {
      activeTools = [...next];
    };

    harness.ctx.cwd = dir;
    harness.ctx.model = currentModel;
    harness.ctx.modelRegistry = {
      getAll: () => {
        const list = [];
        for (const [provider, cfg] of registeredProviders.entries()) {
          for (const m of cfg.models || []) {
            list.push({ ...m, provider });
          }
        }
        return list;
      },
    };
    harness.ctx.sessionManager = {
      getSessionFile: () => currentSessionFile,
    };
    harness.ctx.switchSession = async (path) => {
      switchedPaths.push(path);
      currentSessionFile = path;
      await harness.emit("session_switch", { type: "session_switch" });
      return { cancelled: false };
    };

    try {
      await vakhtaExtension(harness.pi, {
        bin: mockBin,
        env: {
          PATH: process.env.PATH,
          VAKHTA_SERVER_URL: "https://mock.local:8443",
        },
        homeDir: dir,
        mirrorDir: join(dir, "mirrors"),
        blobsDir: join(dir, "blobs"),
        driverHeartbeatIntervalMs: 60_000,
      });

      // 0. Eager startup registration already populated vakhta/<models> before attach!
      assert.ok(
        registeredProviders.has("vakhta"),
        "expected eager vakhta provider registration during extension load",
      );
      assert.ok(
        registeredProviders
          .get("vakhta")
          .models.some((m) => m.id === "claude-opus-5-5"),
      );

      await harness.emit("session_start", {});
      const vakhtaCmd = harness.commands.get("vakhta");
      await vakhtaCmd.handler("attach sess-alpha", harness.ctx);

      // 1. Checkpoint hydrated + seed CAS blob downloaded into blobsDir
      const seedBlob = "a".repeat(64);
      assert.equal(
        readFileSync(join(dir, "blobs", seedBlob), "utf8"),
        "mock-png-bytes",
      );
      assert.ok(
        switchedPaths[switchedPaths.length - 1].endsWith("sess-alpha.jsonl"),
      );
      assert.deepEqual(
        extractBlobSha256Digests(readFileSync(currentSessionFile, "utf8")),
        [seedBlob],
      );

      // 2. LLM shim provider registered under unified "vakhta" provider and preferred model selected
      assert.ok(registeredProviders.has("vakhta"));
      assert.equal(currentModel.provider, "vakhta");
      assert.equal(currentModel.id, "claude-opus-5-5");

      // 3. Remote MCP tools discovered, registered, and swapped into activeTools
      assert.deepEqual(activeTools, ["host_exec", "host_fs_read", "vakhta"]);
      const hostExecTool = harness.tools.get("host_exec");
      assert.ok(hostExecTool, "host_exec remote tool should be registered");
      const execResult = await hostExecTool.execute("tc-1", {
        command: "uname -m",
      });
      assert.equal(execResult.isError, false);
      assert.ok(execResult.content[0].text.includes("remote:host_exec"));

      // 4. Native prompt input is NOT intercepted in driver mode (so paste + local omp loop run)
      const inputRes = await harness.emit("input", {
        text: "Check the pasted screenshot",
        source: "interactive",
      });
      assert.equal(inputRes, undefined);

      // 5. before_agent_start appends remote host driver context
      const beforeRes = await harness.emit("before_agent_start", {
        systemPrompt: "Base prompt",
      });
      assert.ok(beforeRes?.systemPrompt?.includes("sess-alpha"));
      assert.ok(beforeRes?.systemPrompt?.includes("uz801-0"));

      // 6. Simulate a completed turn with a newly pasted image blob -> agent_end uploads blob & checkpoints
      const newBlob = "b".repeat(64);
      writeFileSync(join(dir, "blobs", newBlob), "new-pasted-screenshot-png");
      const updatedJsonl =
        readFileSync(currentSessionFile, "utf8") +
        JSON.stringify({
          type: "message",
          id: "m2",
          parentId: "m1",
          timestamp: "2026-12-08T12:01:00.000Z",
          message: {
            role: "user",
            content: [
              {
                type: "image",
                data: `blob:sha256:${newBlob}`,
                mimeType: "image/png",
              },
            ],
          },
        }) +
        "\n" +
        JSON.stringify({
          type: "message",
          id: "m3",
          parentId: "m2",
          timestamp: "2026-12-08T12:01:05.000Z",
          message: {
            role: "assistant",
            content: [
              { type: "text", text: "Analyzed the pasted screenshot cleanly." },
            ],
          },
        }) +
        "\n";
      writeFileSync(currentSessionFile, updatedJsonl, "utf8");
      await harness.emit("agent_end", { messages: [] });

      // 7. Toggle tools local -> remote live via /vakhta tools
      await vakhtaCmd.handler("tools local", harness.ctx);
      assert.deepEqual(activeTools, ["bash", "read", "write", "vakhta"]);
      await vakhtaCmd.handler("tools remote", harness.ctx);
      assert.deepEqual(activeTools, ["host_exec", "host_fs_read", "vakhta"]);

      // 8. Detach releases lease, restores local tools, keeps ambient vakhta provider, restores model & local session
      await vakhtaCmd.handler("detach", harness.ctx);
      assert.deepEqual(activeTools, ["bash", "read", "write", "vakhta"]);
      assert.ok(
        registeredProviders.has("vakhta"),
        "ambient vakhta provider should stay registered after detach",
      );
      assert.ok(
        registeredProviders.get("vakhta").baseUrl.includes("/s/llm-gateway/"),
        "ambient vakhta provider should point back to llm-gateway after detach",
      );
      assert.equal(currentModel.id, "gemini-4-carbon");
      assert.equal(
        switchedPaths[switchedPaths.length - 1],
        join(dir, "local-session.jsonl"),
      );

      const invocations = readFileSync(logPath, "utf8")
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l).args);
      assert.ok(
        invocations.some((a) => a[0] === "driver" && a[1] === "acquire"),
      );
      assert.ok(invocations.some((a) => a[0] === "cas" && a[1] === "get"));
      assert.ok(invocations.some((a) => a[0] === "cas" && a[1] === "put"));
      assert.ok(
        invocations.some((a) => a[0] === "driver" && a[1] === "checkpoint"),
      );
      assert.ok(
        invocations.some((a) => a[0] === "driver" && a[1] === "heartbeat"),
      );
      assert.ok(
        invocations.some((a) => a[0] === "driver" && a[1] === "release"),
      );
      assert.equal(
        invocations.filter((a) => a[0] === "llm-shim").length,
        1,
        "must reuse the single ambient llm-shim without spawning a redundant second shim",
      );
      assert.ok(
        invocations.some((a) => a[0] === "mcp" && a[1] === "sess-alpha"),
      );
    } finally {
      await harness.emit("session_shutdown", {});
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rewrites remote header.cwd and model_change, prompts on 409 conflict to kick or view RO, and falls back to RO on 403", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vakhta-omp-conflict-"));
    const logPath = join(dir, "invocations.jsonl");

    // 1. writeDriverCheckpointFile handles leading title entry, always aligns cwd, and rewrites model_change.
    const ckptWithTitle = [
      JSON.stringify({ type: "title", v: 1, title: "remote title" }),
      JSON.stringify({
        type: "session",
        version: 3,
        id: "remote-1",
        cwd: "/root",
      }),
      JSON.stringify({
        type: "model_change",
        id: "mc1",
        model: "anthropic/claude-opus-5-5",
      }),
      "",
    ].join("\n");
    const written = writeDriverCheckpointFile(
      "sess-cwd",
      { session: { session_id: "sess-cwd", host_id: "uz801-0" } },
      ckptWithTitle,
      [],
      {
        mirrorDir: join(dir, "mirrors"),
        cwd: "/tmp/local-tab-home",
        provider: "vakhta",
        model: "claude-opus-5-5",
      },
    );
    assert.equal(written.fromCheckpoint, true);
    const parsedLines = readFileSync(written.filePath, "utf8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l));
    assert.equal(parsedLines[1].cwd, "/tmp/local-tab-home");
    assert.equal(parsedLines[1].remoteCwd, "/root");
    assert.equal(parsedLines[2].model, "vakhta/claude-opus-5-5");

    // 2. Mock vakhta returning 409 unless --force is passed (for sess-alpha) and 403 for sess-beta.
    const mockBin = join(dir, "mock-conflict-vakhta");
    writeFileSync(
      mockBin,
      `#!${process.execPath}
import { appendFileSync } from "node:fs";
const args = process.argv.slice(2);
appendFileSync(${JSON.stringify(logPath)}, JSON.stringify(args) + "\\n");
const cmd = args[0];
if (cmd === "sessions") {
  console.log(JSON.stringify([
    { classification: { group: "ops", facet: "a" }, session: { session_id: "sess-alpha", host_id: "uz801-0", epoch: 2, status: "active", deltas: [] } },
    { classification: { group: "ops", facet: "b" }, session: { session_id: "sess-beta", host_id: "uz801-1", epoch: 1, status: "active", deltas: [] } }
  ]));
  process.exit(0);
}
if (cmd === "driver" && args[1] === "acquire") {
  const sid = args[2];
  if (sid === "sess-beta") {
    console.error('error: server returned HTTP 403: {"error":"ephemeral tab grant does not include privilege session:steer"}');
    process.exit(1);
  }
  if (!args.includes("--force")) {
    console.error('error: server returned HTTP 409: {"error":"session sess-alpha is already driven by omp-other-99 (pass force to take over)"}');
    process.exit(1);
  }
  console.log(JSON.stringify({
    session: { session_id: sid, host_id: "uz801-0", epoch: 3, status: "active" },
    lease: { driver_id: "omp-test", epoch: 3, tool_locality: "remote" },
    checkpoint_text: JSON.stringify({ type: "session", version: 3, id: "vakhta-" + sid, cwd: "/root" }) + "\\n"
  }));
  process.exit(0);
}
if (cmd === "driver") {
  console.log(JSON.stringify({ ok: true }));
  process.exit(0);
}
if (cmd === "llm-shim") {
  console.log(JSON.stringify({ bind_addr: "127.0.0.1:41235", port: 41235, local_token: "tok", session_id: args[1], routes: [] }));
  process.stdin.resume();
  process.stdin.on("end", () => process.exit(0));
  process.on("SIGTERM", () => process.exit(0));
}
if (cmd === "mcp") {
  process.exit(1);
}
if (cmd === "attach") {
  console.log(JSON.stringify({ event: "connected", session_id: args[args.length - 1], read_only: true, since_seq: 0 }));
  console.log(JSON.stringify({
    event: "delta",
    delta: { session_id: args[args.length - 1], epoch: 1, seq: 1, kind: "turn_digest", summary: "Replayed history", payload: { exit_code: 0 }, timestamp_ms: 1700000000000 },
    cas_output: "Full replayed history output"
  }));
  const keepAlive = setInterval(() => {}, 1000);
  process.on("SIGTERM", () => { clearInterval(keepAlive); process.exit(0); });
}
`,
      "utf8",
    );
    chmodSync(mockBin, 0o755);

    const harness = createHarness();
    const switchedPaths = [];
    let currentSessionFile = join(dir, "local.jsonl");
    writeFileSync(
      currentSessionFile,
      '{"type":"session","version":3,"id":"local"}\n',
    );
    harness.ctx.cwd = dir;
    harness.ctx.sessionManager = { getSessionFile: () => currentSessionFile };
    harness.ctx.switchSession = async (path) => {
      switchedPaths.push(path);
      currentSessionFile = path;
      await harness.emit("session_switch", { type: "session_switch" });
      return { cancelled: false };
    };

    const selectCalls = [];
    harness.ctx.ui.select = async (title, items) => {
      selectCalls.push({ title, items });
      return items[0]; // choose "Take over driver lease (kick omp-other-99)"
    };

    try {
      vakhtaExtension(harness.pi, {
        bin: mockBin,
        env: {
          PATH: process.env.PATH,
          VAKHTA_SERVER_URL: "https://mock.local:8443",
        },
        homeDir: dir,
        mirrorDir: join(dir, "mirrors"),
        driverHeartbeatIntervalMs: 60_000,
      });

      const vakhtaCmd = harness.commands.get("vakhta");

      // 409 triggers interactive takeover prompt -> user picks kick -> retries with --force!
      await vakhtaCmd.handler("attach sess-alpha", harness.ctx);
      assert.equal(selectCalls.length, 1);
      assert.ok(selectCalls[0].title.includes("omp-other-99"));
      assert.ok(selectCalls[0].items[0].includes("kick omp-other-99"));
      assert.ok(
        switchedPaths[switchedPaths.length - 1].endsWith("sess-alpha.jsonl"),
      );

      // 403 automatically falls back to --ro native mirror so history still replays!
      await vakhtaCmd.handler("attach sess-beta", harness.ctx);
      await waitFor(() => {
        const latest = switchedPaths[switchedPaths.length - 1];
        return (
          latest &&
          readFileSync(latest, "utf8").includes("Full replayed history output")
        );
      });

      await vakhtaCmd.handler("detach", harness.ctx);
    } finally {
      await harness.emit("session_shutdown", {});
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("auto-creates a vakhta-managed session in tabnet mode, blocks when session:create is denied, and requests runner restack on mid-turn shutdown", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vakhta-omp-managed-"));
    const logPath = join(dir, "invocations.jsonl");
    const mockBin = join(dir, "mock-vakhta");
    writeFileSync(
      mockBin,
      `#!${process.execPath}
const fs = require("node:fs");
const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(logPath)}, JSON.stringify({ args }) + "\\n");
const cmd = args[0];
if (cmd === "new") {
  if (process.env.MOCK_DENY_CREATE === "1") {
    console.error("error: server returned HTTP 403: ephemeral tab grant does not include privilege 'session:create'");
    process.exit(1);
  }
  console.log(JSON.stringify({
    session: { session_id: "sess-auto-1", host_id: "uz801-0", epoch: 1, status: "active", deltas: [] },
    classification: { group: "ungrouped", facet: "general" }
  }));
  process.exit(0);
}
if (cmd === "sessions") {
  console.log(JSON.stringify([]));
  process.exit(0);
}
if (cmd === "driver" && args[1] === "acquire") {
  console.log(JSON.stringify({
    session: { session_id: args[2], host_id: "uz801-0", epoch: 1, status: "active" },
    lease: { driver_id: "omp-managed", epoch: 1, tool_locality: "remote" },
    checkpoint_text: null
  }));
  process.exit(0);
}
if (cmd === "driver") {
  console.log(JSON.stringify({ ok: true }));
  process.exit(0);
}
if (cmd === "llm-shim") {
  const sid = args[1];
  console.log(JSON.stringify({
    bind_addr: "127.0.0.1:41239",
    port: 41239,
    local_token: "tok-" + sid,
    session_id: sid,
    routes: [{ name: "claude-pro-max", api_kind: "anthropic", base_url: "http://127.0.0.1:41239/s/" + sid + "/r/claude-pro-max", models: ["claude-fable-5"] }]
  }));
  process.stdin.resume();
  process.stdin.on("end", () => process.exit(0));
  process.on("SIGTERM", () => process.exit(0));
}
if (cmd === "mcp") {
  process.exit(1);
}
`,
      "utf8",
    );
    chmodSync(mockBin, 0o755);

    try {
      // 1. Without session:create, managed mode blocks unmanaged chat cleanly.
      const deniedHarness = createHarness();
      await vakhtaExtension(deniedHarness.pi, {
        bin: mockBin,
        env: {
          PATH: process.env.PATH,
          VAKHTA_SERVER_URL: "https://mock.local:8443",
          VAKHTA_TAB_GRANT_ID: "tab-000001",
          MOCK_DENY_CREATE: "1",
        },
        homeDir: dir,
      });
      const deniedRes = await deniedHarness.emit("input", {
        type: "input",
        text: "hello without create",
        source: "interactive",
      });
      assert.deepEqual(deniedRes, { handled: true });
      assert.ok(
        deniedHarness.notifications.some(
          (n) => n.type === "error" && /session:create/i.test(n.message),
        ),
      );
      await deniedHarness.emit("session_shutdown", {});

      // 2. With session:create, first prompt auto-creates sess-auto-1, binds shim, and
      //    mid-turn session_shutdown releases with --resume-on-runner!
      const harness = createHarness();
      const localFile = join(dir, "managed-turn.jsonl");
      writeFileSync(
        localFile,
        JSON.stringify({ type: "session", version: 3, id: "local" }) +
          "\n" +
          JSON.stringify({
            type: "message",
            id: "m1",
            message: {
              role: "user",
              content: [{ type: "text", text: "build feature" }],
            },
          }) +
          "\n",
      );
      harness.ctx.sessionManager = { getSessionFile: () => localFile };
      const registeredProviders = [];
      const setModels = [];
      harness.pi.registerProvider = (name, cfg) => {
        registeredProviders.push({ name, cfg });
      };
      harness.ctx.model = { provider: "vakhta", id: "claude-fable-5" };
      harness.ctx.modelRegistry = {
        getAll: () =>
          registeredProviders.slice(-1).flatMap(({ name, cfg }) =>
            (cfg.models || []).map((m) => ({
              provider: name,
              id: m.id,
              baseUrl: m.baseUrl,
            })),
          ),
      };
      harness.pi.setModel = async (m) => {
        setModels.push(m);
      };

      await vakhtaExtension(harness.pi, {
        bin: mockBin,
        env: {
          PATH: process.env.PATH,
          VAKHTA_SERVER_URL: "https://mock.local:8443",
          VAKHTA_TAB_GRANT_ID: "tab-000002",
        },
        homeDir: dir,
        driverHeartbeatIntervalMs: 60_000,
      });

      try {
        const inputRes = await harness.emit("input", {
          type: "input",
          text: "build feature",
          source: "interactive",
        });
        // Passed through to omp so omp runs the turn natively under the new vakhta session!
        assert.equal(inputRes, undefined);
        assert.ok(
          setModels.some(
            (m) =>
              m.provider === "vakhta" &&
              m.id === "claude-fable-5" &&
              String(m.baseUrl).includes("/s/sess-auto-1/"),
          ),
        );

        // Start turn, then simulate abrupt tab close (session_shutdown before agent_end).
        await harness.emit("before_agent_start", { systemPrompt: "sys" });
      } finally {
        await harness.emit("session_shutdown", {});
      }

      const calls = readFileSync(logPath, "utf8")
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l));
      assert.ok(
        calls.some(
          (c) =>
            c.args[0] === "driver" &&
            c.args[1] === "release" &&
            c.args[2] === "sess-auto-1" &&
            c.args.includes("--resume-on-runner"),
        ),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("registers in-memory snapshot placeholder when VAKHTA_ENV_FILE is missing and replaces it on SIGCONT without refreshProvider", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vakhta-omp-sigcont-"));
    try {
      const logPath = join(dir, "calls.jsonl");
      const mockBin = createMockVakhtaBin(dir, logPath);
      const envFile = join(dir, "env.sh");
      const routesStamp = join(dir, "routes-loaded");
      const registeredProviders = new Map();
      const setModels = [];
      const refreshProviderCalls = [];

      const harness = createHarness();
      harness.pi.registerProvider = (name, cfg) => {
        registeredProviders.set(name, cfg);
      };
      harness.pi.setModel = async (model) => {
        setModels.push(model);
        harness.ctx.model = model;
        return true;
      };
      harness.ctx.model = {
        provider: "vakhta",
        id: "claude-opus-5-5",
        api: "anthropic-messages",
        baseUrl: "http://127.0.0.1:41234/s/llm-gateway/r/claude-pro-max",
      };
      let providerModelsCalls = 0;
      harness.ctx.modelRegistry = {
        async refreshProvider(providerId, mode) {
          refreshProviderCalls.push({ providerId, mode });
        },
        getProviderModels(provider) {
          providerModelsCalls += 1;
          const cfg = registeredProviders.get(provider);
          if (!cfg) return [];
          return (cfg.models || []).map((m) => ({
            provider,
            id: m.id,
            api: m.api || cfg.api,
            baseUrl: m.baseUrl || cfg.baseUrl,
          }));
        },
        getAll() {
          throw new Error(
            "selectPreferredOmpModel must use getProviderModels instead of getAll() to avoid #ensureFullSnapshot()",
          );
        },
      };

      await vakhtaExtension(harness.pi, {
        bin: mockBin,
        homeDir: dir,
        envFile,
        env: {
          HOME: dir,
          VAKHTA_ENV_FILE: envFile,
          VAKHTA_SNAPSHOT_PLACEHOLDER: "1",
          VAKHTA_SNAPSHOT_BASE_URL:
            "http://127.0.0.1:41234/s/llm-gateway/r/claude-pro-max",
          VAKHTA_LLM_SHIM_BIND: "127.0.0.1:41234",
          VAKHTA_ROUTES_STAMP: routesStamp,
        },
        eagerProvider: true,
        eagerShimTimeoutMs: 4000,
      });

      try {
        await harness.emit("session_start", {});
        // Missing envFile registers only the in-memory placeholder at snapshot build time.
        assert.deepEqual(
          registeredProviders.get("vakhta")?.models?.map((m) => m.id),
          ["claude-opus-5-5"],
        );
        assert.equal(
          registeredProviders.get("vakhta")?.baseUrl,
          "http://127.0.0.1:41234/s/llm-gateway/r/claude-pro-max",
        );
        assert.equal(existsSync(routesStamp), false);

        // Stage per-tab credentials after restore and signal SIGCONT.
        writeFileSync(
          envFile,
          'export VAKHTA_SERVER_URL="https://10.78.0.1:8443"\nexport VAKHTA_AUTO_SESSION="1"\n',
        );
        process.kill(process.pid, "SIGCONT");

        await waitFor(() => existsSync(routesStamp), 4000);
        assert.deepEqual(refreshProviderCalls, []);
        // Matching placeholder id/api/baseUrl skips both modelRegistry lookup and pi.setModel().
        assert.equal(providerModelsCalls, 0);
        assert.equal(setModels.length, 0);
        assert.equal(
          registeredProviders.get("vakhta")?.apiKey,
          "vakhta-local-mock",
        );
        assert.deepEqual(
          registeredProviders.get("vakhta")?.models?.map((m) => m.id),
          ["claude-opus-5-5", "claude-sonnet-5-5"],
        );
      } finally {
        await harness.emit("session_shutdown", {});
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("classifies driver heartbeat lease conflicts without false-matching --epoch CLI flags", () => {
    assert.equal(
      isDriverLeaseConflictError(
        "vakhta driver heartbeat jasper-faint-wren-35 --driver-id omp-unkernel-104 --epoch 2 --ttl-secs 30 --tools remote failed: error: HTTP request failed: error sending request for url (https://10.78.0.1:8443/v1/sessions/jasper-faint-wren-35/driver/heartbeat): client error (Connect): tcp connect error: deadline has elapsed",
      ),
      false,
    );
    assert.equal(
      isDriverLeaseConflictError(
        "vakhta driver heartbeat sess-1 --epoch 2 failed: server returned HTTP 503: service unavailable",
      ),
      false,
    );
    assert.equal(
      isDriverLeaseConflictError(
        "vakhta driver heartbeat sess-1 --epoch 2 failed: server returned HTTP 409: stale epoch",
      ),
      true,
    );
    assert.equal(
      isDriverLeaseConflictError(
        "vakhta driver heartbeat sess-1 --epoch 2 failed: driver lease expired",
      ),
      true,
    );
    assert.equal(
      isDriverLeaseConflictError(
        "vakhta driver heartbeat sess-1 --epoch 2 failed: session is already driven by omp-other-99",
      ),
      true,
    );
  });

  it("auto-managed first prompt reuses single ambient llm-shim without spawning a second shim or touching modelRegistry", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vakhta-fast-first-prompt-"));
    const logPath = join(dir, "cli.log");
    const mockBin = join(dir, "vakhta-mock");
    const harness = createHarness();
    try {
      writeFileSync(
        mockBin,
        `#!${process.execPath}
const fs = require("node:fs");
const readline = require("node:readline");
const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(logPath)}, args.join(" ") + "\\n");
if (args[0] === "llm-shim") {
  const sid = args[1];
  console.log(JSON.stringify({
    bind_addr: "127.0.0.1:41973",
    port: 41973,
    local_token: "tok-ambient",
    session_id: sid,
    routes: [{
      name: "claude-pro-max",
      protocol: "anthropic",
      base_url: "http://127.0.0.1:41973/s/" + sid + "/r/claude-pro-max",
      models: ["claude-opus-5-5"],
    }],
  }));
  process.stdin.resume();
  return;
}
if (args[0] === "new") {
  const hasDriverId = args.includes("--driver-id");
  console.log(JSON.stringify(hasDriverId ? {
    session: { session_id: "fast-sess-1", host_id: "uz801-1", epoch: 1, deltas: [] },
    lease: { epoch: 1 },
  } : {
    session: { session_id: "fast-sess-1", host_id: "unassigned", epoch: 1, deltas: [] },
  }));
  return;
}
if (args[0] === "driver" && args[1] === "acquire") {
  console.log(JSON.stringify({
    session: { session_id: args[2], host_id: "uz801-1", epoch: 1, deltas: [] },
    lease: { epoch: 1 },
  }));
  return;
}
if (args[0] === "driver" && args[1] === "release") {
  console.log(JSON.stringify({ ok: true }));
  return;
}
if (args[0] === "mcp") {
  const rl = readline.createInterface({ input: process.stdin });
  rl.on("line", (line) => {
    if (!line.trim()) return;
    const req = JSON.parse(line);
    if (req.method === "initialize") {
      console.log(JSON.stringify({
        jsonrpc: "2.0",
        id: req.id,
        result: { serverInfo: { name: "vakhta-runner-mcp-uz801-1" } },
      }));
    } else if (req.method === "tools/list") {
      console.log(JSON.stringify({
        jsonrpc: "2.0",
        id: req.id,
        result: { tools: [{ name: "remote_ping", description: "ping", inputSchema: { type: "object" } }] },
      }));
    }
  });
  return;
}
console.log(JSON.stringify({ ok: true }));
`,
        { mode: 0o755 },
      );

      const registered = new Map();
      const registeredTools = [];
      const setModels = [];
      let getProviderModelsCalls = 0;
      harness.pi.registerProvider = (name, cfg) => {
        registered.set(name, cfg);
      };
      harness.pi.registerTool = (tool) => {
        registeredTools.push(tool);
      };
      harness.pi.setModel = async (m) => {
        setModels.push(m);
        harness.ctx.model = m;
        return true;
      };
      harness.pi.getActiveTools = () => ["bash", "vakhta"];
      harness.pi.setActiveTools = async () => {};
      harness.ctx.model = {
        provider: "vakhta",
        id: "claude-opus-5-5",
        api: "anthropic-messages",
        baseUrl: "http://127.0.0.1:41973/s/llm-gateway/r/claude-pro-max",
        identity: { class: "anthropic", family: "claude-opus" },
      };
      harness.ctx.modelRegistry = {
        getProviderModels() {
          getProviderModelsCalls += 1;
          throw new Error(
            "must not trigger modelRegistry.getProviderModels() when selecting from unifiedCfg",
          );
        },
      };

      await vakhtaExtension(harness.pi, {
        bin: mockBin,
        homeDir: dir,
        env: { HOME: dir, VAKHTA_AUTO_SESSION: "1" },
        autoManageSessions: true,
        eagerProvider: true,
        registerSignals: false,
      });
      await harness.emit("session_start", {});

      const res = await harness.emit("input", {
        source: "user",
        text: "first prompt!",
      });
      assert.equal(res, undefined, "input should proceed natively to omp");
      assert.equal(
        getProviderModelsCalls,
        0,
        "must not touch modelRegistry.getProviderModels()",
      );
      assert.equal(
        harness.ctx.model.baseUrl,
        "http://127.0.0.1:41973/s/fast-sess-1/r/claude-pro-max",
      );
      assert.deepEqual(
        harness.ctx.model.identity,
        { class: "anthropic", family: "claude-opus" },
        "must preserve omp finalized model identity metadata",
      );
      assert.equal(
        registered.get("vakhta")?.baseUrl,
        "http://127.0.0.1:41973/s/fast-sess-1/r/claude-pro-max",
      );
      const remoteTools = registeredTools.filter((t) => t.name !== "vakhta");
      assert.equal(
        remoteTools.length > 0 &&
          remoteTools.every((t) => t.defaultInactive === true),
        true,
        "remote MCP tools must register with defaultInactive: true to batch activation into one setActiveTools call",
      );

      const invocations = readFileSync(logPath, "utf8")
        .trim()
        .split("\n")
        .filter(Boolean);
      const shimSpawns = invocations.filter((l) => l.startsWith("llm-shim "));
      assert.equal(
        shimSpawns.length,
        1,
        `expected only 1 ambient llm-shim spawn, got: ${JSON.stringify(shimSpawns)}`,
      );
      const newCalls = invocations.filter((l) => l.startsWith("new "));
      assert.equal(newCalls.length, 1);
      assert.match(newCalls[0], /--driver-id\s+omp-/);
      const acquireCalls = invocations.filter((l) =>
        l.startsWith("driver acquire "),
      );
      assert.equal(
        acquireCalls.length,
        0,
        `expected combined new --driver-id to skip separate driver acquire, got: ${JSON.stringify(acquireCalls)}`,
      );

      // Detaching restores ambient llm-gateway URLs without spawning another shim.
      const vakhtaCmd = harness.commands.get("vakhta");
      await vakhtaCmd.handler("detach", harness.ctx);
      assert.equal(
        harness.ctx.model.baseUrl,
        "http://127.0.0.1:41973/s/llm-gateway/r/claude-pro-max",
      );
      assert.equal(
        registered.get("vakhta")?.baseUrl,
        "http://127.0.0.1:41973/s/llm-gateway/r/claude-pro-max",
      );
    } finally {
      await harness.emit("session_shutdown", {});
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("routes first-prompt create, driver acquire, MCP, and release over warm llm-shim RPC with zero extra subprocess spawns", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vakhta-warm-rpc-"));
    const logPath = join(dir, "cli.log");
    const rpcLogPath = join(dir, "rpc.jsonl");
    const mockBin = join(dir, "vakhta-mock");
    const harness = createHarness();
    try {
      writeFileSync(
        mockBin,
        `#!${process.execPath}
const fs = require("node:fs");
const readline = require("node:readline");
const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(logPath)}, args.join(" ") + "\\n");
if (args[0] === "llm-shim") {
  const sid = args[1];
  console.log(JSON.stringify({
    bind_addr: "127.0.0.1:41974",
    port: 41974,
    local_token: "tok-warm-rpc",
    session_id: sid,
    rpc: true,
    routes: [{
      name: "claude-pro-max",
      protocol: "anthropic",
      base_url: "http://127.0.0.1:41974/s/" + sid + "/r/claude-pro-max",
      models: ["claude-opus-5-5"],
    }],
  }));
  const rl = readline.createInterface({ input: process.stdin });
  rl.on("line", (line) => {
    if (!line.trim()) return;
    const req = JSON.parse(line);
    fs.appendFileSync(${JSON.stringify(rpcLogPath)}, JSON.stringify({ method: req.method, path: req.path }) + "\\n");
    if (req.path === "/v1/sessions") {
      console.log(JSON.stringify({
        id: req.id,
        ok: true,
        result: { session: { session_id: "rpc-sess-1", host_id: "unassigned", epoch: 1, deltas: [] } },
      }));
    } else if (req.path === "/v1/sessions/rpc-sess-1/driver/acquire") {
      console.log(JSON.stringify({
        id: req.id,
        ok: true,
        result: {
          session: { session_id: "rpc-sess-1", host_id: "uz801-1", epoch: 1, deltas: [] },
          lease: { epoch: 1 },
        },
      }));
    } else if (req.path === "/v1/sessions/rpc-sess-1/mcp") {
      const m = req.body?.method;
      if (m === "initialize") {
        console.log(JSON.stringify({
          id: req.id,
          ok: true,
          result: { jsonrpc: "2.0", id: req.body.id, result: { serverInfo: { name: "vakhta-runner-mcp-uz801-1" } } },
        }));
      } else if (m === "tools/list") {
        console.log(JSON.stringify({
          id: req.id,
          ok: true,
          result: { jsonrpc: "2.0", id: req.body.id, result: { tools: [{ name: "host_exec", description: "run", inputSchema: { type: "object" } }] } },
        }));
      } else {
        console.log(JSON.stringify({ id: req.id, ok: true, result: { jsonrpc: "2.0", result: {} } }));
      }
    } else {
      console.log(JSON.stringify({ id: req.id, ok: true, result: { ok: true } }));
    }
  });
  return;
}
console.error("unexpected subprocess: " + args.join(" "));
process.exit(1);
`,
        { mode: 0o755 },
      );

      harness.pi.registerProvider = () => {};
      harness.pi.setModel = async (m) => {
        harness.ctx.model = m;
        return true;
      };
      harness.pi.getActiveTools = () => ["bash", "vakhta"];
      harness.pi.setActiveTools = async () => {};
      harness.ctx.model = {
        provider: "vakhta",
        id: "claude-opus-5-5",
        api: "anthropic-messages",
        baseUrl: "http://127.0.0.1:41974/s/llm-gateway/r/claude-pro-max",
        identity: { class: "anthropic", family: "claude-opus" },
      };

      await vakhtaExtension(harness.pi, {
        bin: mockBin,
        homeDir: dir,
        env: { HOME: dir, VAKHTA_AUTO_SESSION: "1" },
        autoManageSessions: true,
        eagerProvider: true,
        registerSignals: false,
      });
      await harness.emit("session_start", {});

      const res = await harness.emit("input", {
        source: "user",
        text: "hello over warm rpc",
      });
      assert.equal(res, undefined);
      assert.equal(
        harness.ctx.model.baseUrl,
        "http://127.0.0.1:41974/s/rpc-sess-1/r/claude-pro-max",
      );

      const vakhtaCmd = harness.commands.get("vakhta");
      await vakhtaCmd.handler("detach", harness.ctx);

      const invocations = readFileSync(logPath, "utf8")
        .trim()
        .split("\n")
        .filter(Boolean);
      assert.equal(
        invocations.length,
        1,
        `expected ONLY the single ambient llm-shim subprocess, got: ${JSON.stringify(invocations)}`,
      );
      const rpcPaths = readFileSync(rpcLogPath, "utf8")
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l).path);
      assert.ok(rpcPaths.includes("/v1/sessions"));
      assert.ok(rpcPaths.includes("/v1/sessions/rpc-sess-1/driver/acquire"));
      assert.ok(rpcPaths.includes("/v1/sessions/rpc-sess-1/mcp"));
      assert.ok(rpcPaths.includes("/v1/sessions/rpc-sess-1/driver/release"));
    } finally {
      await harness.emit("session_shutdown", {});
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
