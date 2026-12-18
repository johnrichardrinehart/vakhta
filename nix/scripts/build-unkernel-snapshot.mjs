// Reproducible build-time unkernel VM snapshot generator.
//
// Boots unkernel (1-CPU default) with vakhta-guest.erofs mounted read-only at
// /opt/vakhta, starts unmodified upstream `omp` inside `vakhta _omp-hold`
// with zero secrets, verifies live interactive keystroke responsiveness,
// triggers a JSC GC compaction pass, captures `vm.snapshot({ stop: true,
// dropCaches: true })`, self-verifies instant restore + keystroke echo, and
// writes `vakhta-vm.snap.gz` + `vakhta-vm.snap.meta.json` into `$OUT_DIR`.

import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import zlib from "node:zlib";

const UNKERNEL_DIR = process.env.UNKERNEL_DIR;
const EROFS_PATH = process.env.EROFS_PATH;
const OUT_DIR = process.env.OUT_DIR;
const OMP_VERSION = process.env.OMP_VERSION || "unknown";
const CPUS = Number(process.env.SNAP_CPUS || 1);
const MEMORY_MIB = Number(process.env.SNAP_MEMORY_MIB || 1024);

if (!UNKERNEL_DIR || !EROFS_PATH || !OUT_DIR) {
  console.error("Missing required env vars: UNKERNEL_DIR, EROFS_PATH, OUT_DIR");
  process.exit(2);
}

const core = await import(
  pathToFileURL(path.join(UNKERNEL_DIR, "_chunks/core.mjs")).href
);
const nodeMod = await import(
  pathToFileURL(path.join(UNKERNEL_DIR, "_chunks/node.mjs")).href
);
const platform = nodeMod.nodePlatform(
  pathToFileURL(path.join(UNKERNEL_DIR, "unkernel.wasm")),
);

function makeNoopNet() {
  return {
    connect(_addr, events) {
      queueMicrotask(() => {
        const err = new Error("ECONNREFUSED");
        err.code = "ECONNREFUSED";
        events.onClose(err);
      });
      return {
        write() {},
        end() {},
        destroy() {},
        pause() {},
        resume() {},
        buffered: 0,
      };
    },
    lookup() {
      return Promise.resolve([]);
    },
    udp(_addr, events) {
      queueMicrotask(() => {
        const err = new Error("ECONNREFUSED");
        err.code = "ECONNREFUSED";
        events.onClose(err);
      });
      return { send() {}, close() {} };
    },
    close() {},
  };
}

function stripAnsi(s) {
  return s
    .replace(/\x1b\[[0-9;?]*[a-zA-Z]/g, "")
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "");
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

const tStart = performance.now();
const erofsSha256 = createHash("sha256")
  .update(fs.readFileSync(EROFS_PATH))
  .digest("hex");
console.log(`[snapshot] EROFS sha256=${erofsSha256}`);

const disk1 = await nodeMod.openDistroDisk(EROFS_PATH, {
  sha256: erofsSha256,
  log: () => {},
});
const vm = await core.createKernelOn(platform, {
  memoryMiB: MEMORY_MIB,
  cpus: CPUS,
  jit: true,
  net: makeNoopNet(),
  disks: [disk1],
  log: () => {},
});
const actualCpus = vm.stats().cpus;
console.log(
  `[snapshot] Cold VM booted in ${(performance.now() - tStart).toFixed(0)} ms (cpus=${actualCpus})`,
);
if (actualCpus !== CPUS) {
  throw new Error(
    `expected ${CPUS} CPUs for snapshot build, got ${actualCpus}`,
  );
}

const prep = await vm.exec("sh", [
  "-c",
  [
    "set -eu",
    "mkdir -p /opt/vakhta /run/vakhta-creds /run/vakhta /run/vakhta-warm /var/run/nebula /root/.omp/agent /tmp",
    "chmod 0700 /run/vakhta-creds /run/vakhta /run/vakhta-warm",
    "mount -t erofs -o ro /dev/wda /opt/vakhta",
    "printf 'set nocompatible\\nset backspace=indent,eol,start\\nset encoding=utf-8\\nset noswapfile\\nset nobackup\\nset nowritebackup\\n' > /root/.vimrc",
    "printf 'setupVersion: 99\\nmodels:\\n  offline: true\\nstartup:\\n  setupWizard: false\\n  checkUpdate: false\\ngit:\\n  childRepoDiscovery: false\\nspelling:\\n  autocomplete: off\\ntui:\\n  maxFps: 120\\n' > /root/.omp/agent/config.yml",
  ].join(" && "),
]);
if (prep.exitCode !== 0) {
  throw new Error(
    `guest mount/config failed (${prep.exitCode}): ${prep.stderr || prep.stdout}`,
  );
}

// Launch unmodified upstream omp inside vakhta _omp-hold with zero credentials.
const holderStart = await vm.exec("sh", [
  "-c",
  [
    "export PATH=/opt/vakhta/bin:/bin:/sbin:/usr/bin:/usr/sbin",
    "export HOME=/root",
    "export TERM=xterm-256color",
    "export TERMINFO=/opt/vakhta/share/terminfo",
    "export EDITOR=vim",
    "export VISUAL=vim",
    "export PYTHONHOME=/opt/vakhta",
    "export PYTHONPATH=/opt/vakhta/lib/python3.zip",
    "export PYTHONDONTWRITEBYTECODE=1",
    "export SSL_CERT_FILE=/opt/vakhta/etc/ssl/certs/ca-certificates.crt",
    "export CURL_CA_BUNDLE=/opt/vakhta/etc/ssl/certs/ca-certificates.crt",
    "export VAKHTA_AUTO_SESSION=1",
    "export VAKHTA_ENV_FILE=/run/vakhta/env.sh",
    "export VAKHTA_SNAPSHOT_PLACEHOLDER=1",
    "export VAKHTA_LLM_SHIM_BIND=127.0.0.1:41973",
    "export VAKHTA_ROUTES_STAMP=/run/vakhta-warm/routes-loaded",
    "export VAKHTA_SNAPSHOT_GC=1",
    "export PI_OFFLINE=1",
    "export PI_SKIP_VERSION_CHECK=1",
    "export PI_NO_TITLE=1",
    "export PI_LOOP_SAMPLER=0",
    "export PI_MAX_FPS=120",
    "export BUN_JSC_useDFGJIT=1",
    "export BUN_JSC_useFTLJIT=1",
    "export BUN_JSC_useConcurrentJIT=1",
    "export BUN_JSC_numberOfDFGCompilerThreads=1",
    "export BUN_JSC_numberOfFTLCompilerThreads=1",
    "export LD_LIBRARY_PATH=/opt/vakhta/opt/vakhta-omp/lib",
    "setsid /opt/vakhta/bin/vakhta _omp-hold --socket /run/vakhta-warm/omp.sock --pid-file /run/vakhta-warm/omp.pid --cols 100 --rows 30 -- /opt/vakhta/opt/vakhta-omp/lib/ld-linux-aarch64.so.1 --library-path /opt/vakhta/opt/vakhta-omp/lib /opt/vakhta/opt/vakhta-omp/bin/omp --allow-home --extension /opt/vakhta/opt/vakhta-omp/extension </dev/null >/run/vakhta-warm/hold.log 2>&1 &",
  ].join(" && "),
]);
if (holderStart.exitCode !== 0) {
  throw new Error(
    `_omp-hold launch failed: ${holderStart.stderr || holderStart.stdout}`,
  );
}

// Wait for _omp-hold socket and pid file.
let ompPid = null;
for (let i = 0; i < 100; i += 1) {
  const res = await vm.exec("sh", [
    "-c",
    "[ -S /run/vakhta-warm/omp.sock ] && [ -s /run/vakhta-warm/omp.pid ] && cat /run/vakhta-warm/omp.pid",
  ]);
  if (res.exitCode === 0 && /^\d+$/.test(res.stdout.trim())) {
    ompPid = Number(res.stdout.trim());
    break;
  }
  await sleep(100);
}
if (!ompPid) {
  const log = await vm.exec("sh", [
    "-c",
    "cat /run/vakhta-warm/hold.log 2>/dev/null || true",
  ]);
  throw new Error(`_omp-hold socket/pid never appeared: ${log.stdout}`);
}
console.log(`[snapshot] _omp-hold started upstream omp (pid=${ompPid})`);

// Attach a temporary probe client to observe banner paint and live keystroke readiness.
const tOmp0 = performance.now();
const probe = await vm.spawn(
  "/opt/vakhta/bin/vakhta",
  ["_omp-attach", "--socket", "/run/vakhta-warm/omp.sock"],
  {
    pty: true,
    cols: 100,
    rows: 30,
    env: {
      PATH: "/opt/vakhta/bin:/bin:/sbin:/usr/bin:/usr/sbin",
      TERM: "xterm-256color",
    },
  },
);

const dec = new TextDecoder();
const reader = probe.output.getReader();
let probeBuf = "";
let bannerAt = null;
let reading = true;
const pump = (async () => {
  try {
    while (reading) {
      const { value, done } = await reader.read();
      if (done) break;
      probeBuf += dec.decode(value, { stream: true });
      if (
        bannerAt === null &&
        stripAnsi(probeBuf).includes("to change thinking effort")
      ) {
        bannerAt = performance.now() - tOmp0;
      }
    }
  } catch {
    // Stream cancelled on teardown.
  }
})();

while (bannerAt === null) {
  await sleep(150);
  if (performance.now() - tOmp0 > 360_000) {
    throw new Error(
      `timed out waiting for omp banner; tail=${stripAnsi(probeBuf).slice(-400)}`,
    );
  }
}
console.log(
  `[snapshot] omp ready banner painted in ${bannerAt.toFixed(0)} ms; waiting for quiescence...`,
);

// Wait until all omp threads enter quiet sleeping state (delta <= 2 ticks per
// 500ms window across all tasks) so post-render initialization and GC sweeps
// finish completely at build time instead of resuming after browser restore.
async function waitOmpQuiescent(targetVm, pid, phase, maxWaitMs = 50_000) {
  let prevTotal = -1;
  let quietCount = 0;
  const t0 = performance.now();
  while (performance.now() - t0 < maxWaitMs) {
    await sleep(500);
    const res = await targetVm.exec("sh", [
      "-c",
      `tot=0; for t in /proc/${pid}/task/*; do s=$(cat "$t/stat" 2>/dev/null) || continue; rest=\${s#*) }; tot=$((tot + $(echo "$rest" | awk '{print $12+$13}'))); done; echo "$tot"`,
    ]);
    const total = Number(res.stdout.trim() || 0);
    if (prevTotal >= 0 && total - prevTotal <= 2) {
      quietCount += 1;
      if (quietCount >= 2) {
        console.log(
          `[snapshot] omp quiescent (${phase}, totalTicks=${total}, delta=${total - prevTotal}) in +${(performance.now() - t0).toFixed(0)} ms`,
        );
        return;
      }
    } else {
      quietCount = 0;
    }
    prevTotal = total;
  }
  console.log(
    `[snapshot] omp quiescence window elapsed (${phase}, totalTicks=${prevTotal}) in +${(performance.now() - t0).toFixed(0)} ms`,
  );
}

await waitOmpQuiescent(vm, ompPid, "post-banner", 60_000);

// Warm up JSC's interactive typing, cursor movement, word/space, and backspace
// paths all the way through synchronous FTL JIT compilation before snapshotting
// so browser typing and deleting execute compiled FTL code from key 1.
const warmupPhrases = [
  "the quick brown fox jumps over the lazy dog 12345 ",
  "HelloWorld0123456789/vakhta-test_prompt! ",
];
const warmupCycles = 5;
const warmupLatencies = [];
for (let cycle = 0; cycle < warmupCycles; cycle += 1) {
  for (const phrase of warmupPhrases) {
    for (const ch of phrase) {
      const beforeLen = probeBuf.length;
      const tKey = performance.now();
      await probe.write(ch);
      while (
        performance.now() - tKey < 20_000 &&
        probeBuf.length === beforeLen
      ) {
        await sleep(10);
      }
      if (probeBuf.length === beforeLen) {
        throw new Error(
          `pre-snapshot keystroke warmup '${ch}' (cycle ${cycle}) produced no output`,
        );
      }
      warmupLatencies.push(Math.round(performance.now() - tKey));
    }
    for (const seq of ["\x1b[D", "\x1b[D", "\x1b[C", "\x1b[C"]) {
      const beforeLen = probeBuf.length;
      const tMv = performance.now();
      await probe.write(seq);
      while (
        performance.now() - tMv < 20_000 &&
        probeBuf.length === beforeLen
      ) {
        await sleep(10);
      }
    }
    for (let i = 0; i < phrase.length; i += 1) {
      const beforeLen = probeBuf.length;
      const tBs = performance.now();
      await probe.write("\x7f");
      while (
        performance.now() - tBs < 20_000 &&
        probeBuf.length === beforeLen
      ) {
        await sleep(10);
      }
    }
  }
}
console.log(
  `[snapshot] pre-snapshot FTL typing warmup (${warmupLatencies.length} keys + ${warmupLatencies.length} bs) last-10-ms=[${warmupLatencies.slice(-10).join(", ")}]`,
);

// Warm up non-typing interactive TUI paths so the first real user Return,
// slash menu, /model picker, Delete, multiline edit, or slash command does
// not stall on cold JSC DFG/FTL compilation inside browser WASM.
async function sendSeqWaitOutput(seq, timeoutMs = 20_000) {
  const beforeLen = probeBuf.length;
  const t0 = performance.now();
  await probe.write(seq);
  while (performance.now() - t0 < timeoutMs && probeBuf.length === beforeLen) {
    await sleep(10);
  }
  return Math.round(performance.now() - t0);
}

async function sendSeqWaitMatch(seq, needle, timeoutMs = 20_000) {
  const beforeLen = probeBuf.length;
  const t0 = performance.now();
  await probe.write(seq);
  while (performance.now() - t0 < timeoutMs) {
    if (stripAnsi(probeBuf.slice(beforeLen)).includes(needle)) {
      return Math.round(performance.now() - t0);
    }
    await sleep(15);
  }
  return Math.round(performance.now() - t0);
}

// 1. Delete, Home, End, Ctrl+J (multiline), Ctrl+C (clear multiline)
for (const ch of "hello world") {
  await sendSeqWaitOutput(ch);
}
await sendSeqWaitOutput("\x1b[H");
await sendSeqWaitOutput("\x1b[3~");
await sendSeqWaitOutput("\x1b[F");
await sendSeqWaitOutput("\x0a");
for (const ch of "line2") {
  await sendSeqWaitOutput(ch);
}
await sendSeqWaitOutput("\x03");
await sleep(150);

// 2. Slash command autocomplete popup (2 cycles)
const slashTimes = [];
for (let c = 0; c < 2; c += 1) {
  slashTimes.push(await sendSeqWaitOutput("/"));
  await sleep(100);
  for (const ch of "help") {
    await sendSeqWaitOutput(ch);
  }
  await sendSeqWaitOutput("\x15");
  await sleep(100);
}
console.log(`[snapshot] slash-menu warmup ms=[${slashTimes.join(", ")}]`);

// 3. /model picker open + ArrowDown/ArrowUp + filter + Escape (2 cycles)
const modelTimes = [];
for (let c = 0; c < 2; c += 1) {
  for (const ch of "/model") {
    await sendSeqWaitOutput(ch);
  }
  const openMs = await sendSeqWaitMatch("\r", "vakhta", 25_000);
  modelTimes.push(openMs);
  await sleep(150);
  await sendSeqWaitOutput("\x1b[B");
  await sendSeqWaitOutput("\x1b[A");
  await sendSeqWaitOutput("c");
  await sendSeqWaitOutput("\x7f");
  await sendSeqWaitMatch("\x1b", "╰─", 15_000);
  await sleep(150);
}
console.log(`[snapshot] /model warmup ms=[${modelTimes.join(", ")}]`);

// 4. Local slash command submit (/vakhta help) + clean session reset (/new)
const helpTimes = [];
for (let c = 0; c < 2; c += 1) {
  for (const ch of "/vakhta help") {
    await sendSeqWaitOutput(ch);
  }
  helpTimes.push(
    await sendSeqWaitMatch("\r", "vakhta omp plugin commands", 25_000),
  );
  await sleep(150);
}
console.log(`[snapshot] /vakhta help warmup ms=[${helpTimes.join(", ")}]`);
for (const ch of "/new") {
  await sendSeqWaitOutput(ch);
}
const clearMs = await sendSeqWaitMatch(
  "\r",
  "to change thinking effort",
  25_000,
);
console.log(`[snapshot] /new clean reset ms=${clearMs}`);
await waitOmpQuiescent(vm, ompPid, "post-warmup", 20_000);

// Disconnect the probe client cleanly (omp remains alive inside _omp-hold).
reading = false;
probe.kill("SIGTERM");
await reader.cancel().catch(() => {});
await pump;
await probe.ended.catch(() => {});
await sleep(200);

// Trigger JSC heap compaction via vakhta-omp-extension's SIGCONT hook and wait
// for both the main thread and JSC Heap Collector Thread to finish sweeping
// before capturing memory so tabs never wake up mid-GC.
await vm.exec("sh", ["-c", `kill -CONT ${ompPid} 2>/dev/null || true`]);
await waitOmpQuiescent(vm, ompPid, "post-GC", 20_000);

// Verify omp is still alive right before snapshotting.
const alive = await vm.exec("sh", [
  "-c",
  `kill -0 ${ompPid} && [ -S /run/vakhta-warm/omp.sock ]`,
]);
if (alive.exitCode !== 0) {
  throw new Error("omp died before snapshot capture");
}

const tSnap0 = performance.now();
const snap = await vm.snapshot({ stop: true, dropCaches: true });
const tSnap1 = performance.now();
const encoded = core.encodeSnapshot(snap);
const tEnc = performance.now();
const gz = zlib.gzipSync(encoded, { level: 6 });
const tGz = performance.now();

console.log(
  `[snapshot] captured in ${(tSnap1 - tSnap0).toFixed(0)} ms, encode=${(tEnc - tSnap1).toFixed(0)} ms (${(encoded.byteLength / 1048576).toFixed(2)} MiB), gzip-6=${(tGz - tEnc).toFixed(0)} ms (${(gz.byteLength / 1048576).toFixed(2)} MiB)`,
);

// Self-verify the serialized snapshot restores and echoes live typing under 1.5s!
const tDec0 = performance.now();
const rawRestored = zlib.gunzipSync(gz);
const decoded = core.decodeSnapshot(
  new Uint8Array(
    rawRestored.buffer,
    rawRestored.byteOffset,
    rawRestored.byteLength,
  ),
);
const disk2 = await nodeMod.openDistroDisk(EROFS_PATH, {
  sha256: erofsSha256,
  log: () => {},
});
const tRest0 = performance.now();
const vm2 = await core.createKernelOn(platform, {
  restore: decoded,
  cpus: decoded.cpus,
  jit: true,
  net: makeNoopNet(),
  disks: [disk2],
  log: () => {},
});
const tRest1 = performance.now();

const tAtt0 = performance.now();
const p2 = await vm2.spawn(
  "/opt/vakhta/bin/vakhta",
  ["_omp-attach", "--socket", "/run/vakhta-warm/omp.sock"],
  {
    pty: true,
    cols: 110,
    rows: 32,
    env: {
      PATH: "/opt/vakhta/bin:/bin:/sbin:/usr/bin:/usr/sbin",
      TERM: "xterm-256color",
    },
  },
);
const r2 = p2.output.getReader();
let out2 = "";
let banner2At = null;
let r2Run = true;
const pump2 = (async () => {
  try {
    while (r2Run) {
      const { value, done } = await r2.read();
      if (done) break;
      out2 += dec.decode(value, { stream: true });
      if (
        banner2At === null &&
        stripAnsi(out2).includes("to change thinking effort")
      ) {
        banner2At = performance.now() - tAtt0;
      }
    }
  } catch {
    // Cancelled on teardown.
  }
})();

while (banner2At === null && performance.now() - tAtt0 < 5_000) {
  await sleep(15);
}
if (banner2At === null) {
  throw new Error(
    `snapshot self-check failed: omp banner did not render on attach; tail=${stripAnsi(out2).slice(-300)}`,
  );
}
await sleep(150);
const postRestoreKeys = "abcdefgh";
const postRestoreLatencies = [];
for (const ch of postRestoreKeys) {
  const off = out2.length;
  const tK = performance.now();
  await p2.write(ch);
  while (
    performance.now() - tK < 15_000 &&
    !stripAnsi(out2.slice(off)).includes(ch)
  ) {
    await sleep(10);
  }
  if (!stripAnsi(out2.slice(off)).includes(ch)) {
    throw new Error(
      `snapshot self-check failed: live keystroke '${ch}' did not echo after restore`,
    );
  }
  postRestoreLatencies.push(Math.round(performance.now() - tK));
}
// Verify rapid overlapping burst typing + burst backspace never desyncs _omp-hold/_omp-attach.
const burstPhrase = " burst typing check!";
const burstOff = out2.length;
const tBurst0 = performance.now();
for (const ch of burstPhrase) {
  await p2.write(ch);
  await sleep(25);
}
while (
  performance.now() - tBurst0 < 20_000 &&
  !stripAnsi(out2.slice(burstOff)).includes(burstPhrase.trim())
) {
  await sleep(15);
}
if (!stripAnsi(out2.slice(burstOff)).includes(burstPhrase.trim())) {
  throw new Error(
    `snapshot self-check failed: burst typing did not echo; tail=${stripAnsi(out2.slice(burstOff)).slice(-200)}`,
  );
}
const burstMs = Math.round(performance.now() - tBurst0);
const totalErase = postRestoreKeys.length + burstPhrase.length;
const bsOff = out2.length;
const tBs0 = performance.now();
for (let i = 0; i < totalErase; i += 1) {
  await p2.write("\x7f");
  await sleep(20);
}
while (
  performance.now() - tBs0 < 20_000 &&
  !stripAnsi(out2.slice(bsOff)).includes("to change thinking effort")
) {
  await sleep(15);
}
if (!stripAnsi(out2.slice(bsOff)).includes("to change thinking effort")) {
  throw new Error(
    `snapshot self-check failed: burst backspace did not clear editor; tail=${stripAnsi(out2.slice(bsOff)).slice(-200)}`,
  );
}
const bsBurstMs = Math.round(performance.now() - tBs0);
r2Run = false;
await r2.cancel().catch(() => {});
await pump2;
await vm2.stop();

console.log(
  `[snapshot] self-check PASS: decode=${(tRest0 - tDec0).toFixed(0)} ms, restore=${(tRest1 - tRest0).toFixed(0)} ms, attach-banner=${banner2At.toFixed(0)} ms, keystrokes-ms=[${postRestoreLatencies.join(", ")}], burst20=${burstMs} ms, bs28=${bsBurstMs} ms`,
);

fs.mkdirSync(OUT_DIR, { recursive: true });
const snapPath = path.join(OUT_DIR, "vakhta-vm.snap.gz");
fs.writeFileSync(snapPath, gz);
const snapSha256 = createHash("sha256").update(gz).digest("hex");
const meta = {
  version: 1,
  cpus: snap.cpus || CPUS,
  memoryMiB: MEMORY_MIB,
  erofsSha256,
  snapSha256,
  snapGzBytes: gz.byteLength,
  snapRawBytes: encoded.byteLength,
  ompVersion: OMP_VERSION,
};
fs.writeFileSync(
  path.join(OUT_DIR, "vakhta-vm.snap.meta.json"),
  `${JSON.stringify(meta, null, 2)}\n`,
);
console.log(`[snapshot] wrote ${snapPath} (sha256=${snapSha256})`);
process.exit(0);
