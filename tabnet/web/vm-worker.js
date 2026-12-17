// Dedicated Web Worker hosting unkernel off the main UI thread, pre-restored
// on page load so the guest Linux shell starts immediately upon authorization.

import {
  bundledKernelUrl,
  createKernel,
  decodeSnapshot,
  loadKernelModule,
  openDistroDisk,
  MAX_CPUS,
} from "/tabnet/unkernel/web.mjs";
import { createVakhtaRelayNetBackend } from "/tabnet/relay-net.js";

const SNAP_CACHE_NAME = "vakhta-vm-snap-v1";

let vm = null;
let net = null;
let activePty = null;
let activeBootGen = 0;
let attachFileSeq = 0;
let prewarmPromise = null;
let pendingPtyInput = "";
let ptyInputFlushing = false;
let jitWarmupPromise = null;
let jitWarmupCancel = false;
let shellStartRequested = false;

function flushPtyInput() {
  if (ptyInputFlushing || !activePty || !pendingPtyInput) return;
  const pty = activePty;
  const chunk = pendingPtyInput;
  pendingPtyInput = "";
  ptyInputFlushing = true;
  pty
    .write(chunk)
    .catch(() => {})
    .finally(() => {
      ptyInputFlushing = false;
      if (activePty === pty && pendingPtyInput) {
        flushPtyInput();
      }
    });
}

function toBase64(text) {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

async function fetchAndDecompressSnapshot(snapUrl) {
  let resp = null;
  let cache = null;
  if (typeof caches !== "undefined") {
    try {
      cache = await caches.open(SNAP_CACHE_NAME);
      resp = await cache.match(snapUrl);
    } catch (_) {
      cache = null;
      resp = null;
    }
  }
  if (!resp) {
    resp = await fetch(snapUrl);
    if (!resp.ok) {
      throw new Error(`fetch ${snapUrl} failed: HTTP ${resp.status}`);
    }
    if (cache) {
      try {
        const keys = await cache.keys();
        await cache.put(snapUrl, resp.clone());
        for (const oldReq of keys) {
          if (
            new URL(oldReq.url).pathname + new URL(oldReq.url).search !==
            snapUrl
          ) {
            await cache.delete(oldReq);
          }
        }
      } catch (_) {
        // Cache Storage quota or private browsing errors are non-fatal.
      }
    }
  }
  if (typeof DecompressionStream !== "function" || !resp.body) {
    throw new Error("DecompressionStream('gzip') unavailable");
  }
  const decompressed = resp.body.pipeThrough(new DecompressionStream("gzip"));
  const buf = await new Response(decompressed).arrayBuffer();
  return new Uint8Array(buf);
}

async function tryRestoreSnapshot(netBackend) {
  const metaResp = await fetch("/tabnet/vakhta-vm.snap.meta.json", {
    cache: "no-store",
  });
  if (!metaResp.ok) {
    throw new Error(`snapshot metadata HTTP ${metaResp.status}`);
  }
  const meta = await metaResp.json();
  if (!meta || !meta.erofsSha256 || !meta.snapSha256) {
    throw new Error("snapshot metadata incomplete");
  }
  const snapUrl = `/tabnet/vakhta-vm.snap.gz?v=${encodeURIComponent(meta.snapSha256)}`;
  const erofsUrl = `/tabnet/vakhta-guest.erofs?v=${encodeURIComponent(meta.erofsSha256)}`;
  const [rawSnapBytes, disk] = await Promise.all([
    fetchAndDecompressSnapshot(snapUrl),
    openDistroDisk(erofsUrl, {
      sha256: meta.erofsSha256,
      prefetch: false,
      ignoreValidator: true,
    }),
  ]);
  const snap = decodeSnapshot(rawSnapBytes);
  const restoredVm = await createKernel({
    restore: snap,
    cpus: snap.cpus || meta.cpus || 1,
    jit: true,
    net: netBackend,
    disks: [disk],
  });
  return restoredVm;
}

function shellSingleQuote(text) {
  return `'${text.replace(/'/g, "'\\''")}'`;
}

function stripAnsiText(text) {
  return text
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "")
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "");
}

// Silently exercise omp's interactive input and delete paths inside the
// restored browser VM while the user is still on onboarding or waiting for
// approval. This populates unkernel's in-tab AArch64->WASM JIT cache ahead of
// time so the first real user keystroke never incurs a cold JIT compile stall.
function startBackgroundOmpJitWarmup(kernel) {
  if (jitWarmupPromise || shellStartRequested || activePty) return;
  jitWarmupCancel = false;
  const run = (async () => {
    let probe = null;
    let reader = null;
    let typed = 0;
    try {
      probe = await kernel.spawn(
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
      reader = probe.output.getReader();
      const dec = new TextDecoder();
      let buf = "";
      let onChunk = null;
      let bannerSeen = false;
      const pump = (async () => {
        try {
          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            const s = dec.decode(value, { stream: true });
            buf += s;
            if (
              !bannerSeen &&
              stripAnsiText(buf).includes("to change thinking effort")
            ) {
              bannerSeen = true;
            }
            if (onChunk) onChunk(s);
          }
        } catch (_) {}
      })();

      const waitBannerStart = performance.now();
      while (
        !bannerSeen &&
        !jitWarmupCancel &&
        performance.now() - waitBannerStart < 4000
      ) {
        await new Promise((r) => setTimeout(r, 15));
      }

      const sendAndAwaitEcho = async (seq, timeoutMs) => {
        let timer = null;
        let resolved = false;
        const p = new Promise((resolve) => {
          onChunk = () => {
            if (!resolved) {
              resolved = true;
              onChunk = null;
              if (timer) clearTimeout(timer);
              resolve(true);
            }
          };
          timer = setTimeout(() => {
            if (!resolved) {
              resolved = true;
              onChunk = null;
              resolve(false);
            }
          }, timeoutMs);
        });
        await probe.write(seq);
        await p;
      };

      if (bannerSeen && !jitWarmupCancel) {
        const sample = "ab";
        for (const ch of sample) {
          if (jitWarmupCancel) break;
          await sendAndAwaitEcho(ch, 5000);
          typed += 1;
        }
        if (!jitWarmupCancel && typed > 0) {
          await sendAndAwaitEcho("\x1b[D", 2000);
          await sendAndAwaitEcho("\x1b[C", 2000);
        }
        // Always erase every character we typed so the editor remains empty.
        while (typed > 0) {
          await sendAndAwaitEcho("\x7f", 2000);
          typed -= 1;
        }
        // Also warm the slash-menu multi-row redraw path in browser WASM JIT
        // when time permits, then erase '/' so the prompt remains spotless.
        if (!jitWarmupCancel) {
          await sendAndAwaitEcho("/", 5000);
          typed += 1;
          while (typed > 0) {
            await sendAndAwaitEcho("\x7f", 2000);
            typed -= 1;
          }
        }
      }

      try {
        probe.kill("SIGTERM");
      } catch (_) {}
      if (reader) await reader.cancel().catch(() => {});
      await pump;
      await probe.ended.catch(() => {});
    } catch (_) {
      if (probe) {
        while (typed > 0) {
          try {
            await probe.write("\x7f");
          } catch (_) {
            break;
          }
          typed -= 1;
        }
        try {
          probe.kill("SIGTERM");
        } catch (_) {}
      }
      if (reader) await reader.cancel().catch(() => {});
    } finally {
      if (jitWarmupPromise === run) {
        jitWarmupPromise = null;
      }
    }
  })();
  jitWarmupPromise = run;
}

async function stopBackgroundOmpJitWarmup() {
  jitWarmupCancel = true;
  if (jitWarmupPromise) {
    await jitWarmupPromise.catch(() => {});
  }
}

async function ensureVmBooted(requestedCpus) {
  if (prewarmPromise) return prewarmPromise;
  const bootPromise = (async () => {
    const cpuCount = Math.max(
      1,
      Math.min(
        MAX_CPUS || 16,
        Number(requestedCpus) || self.navigator?.hardwareConcurrency || 4,
      ),
    );
    net = createVakhtaRelayNetBackend({
      wsUrl: null,
      onStatus: (status) => {
        self.postMessage({
          type: "net-status",
          bootGen: activeBootGen,
          status,
        });
      },
    });
    let restored = false;
    try {
      vm = await tryRestoreSnapshot(net);
      restored = true;
    } catch (err) {
      console.warn(
        "[vakhta] snapshot restore unavailable; falling back to cold boot:",
        err && err.message ? err.message : err,
      );
      const [disk, kernelModule] = await Promise.all([
        openDistroDisk("/tabnet/vakhta-guest.erofs", {
          prefetch: false,
          ignoreValidator: true,
        }),
        loadKernelModule(bundledKernelUrl, { smp: cpuCount > 1 }),
      ]);
      vm = await createKernel({
        kernel: kernelModule,
        memoryMiB: 1024,
        cpus: cpuCount,
        jit: true,
        net,
        disks: [disk],
      });
      const mountRes = await vm.exec("sh", [
        "-c",
        "mkdir -p /opt/vakhta /run/vakhta-creds && chmod 0700 /run/vakhta-creds && mount -t erofs -o ro /dev/wda /opt/vakhta",
      ]);
      if (mountRes.exitCode !== 0) {
        throw new Error(
          `mount vakhta-guest.erofs failed (${mountRes.exitCode}): ${mountRes.stderr || mountRes.stdout}`,
        );
      }
    }

    const actualCpus = vm.stats ? vm.stats().cpus : cpuCount;
    self.postMessage({ type: "ready", cpus: actualCpus, restored });
    if (restored && !shellStartRequested) {
      startBackgroundOmpJitWarmup(vm);
    }
    return vm;
  })();
  const tracked = bootPromise.catch((err) => {
    if (prewarmPromise === tracked) {
      prewarmPromise = null;
    }
    if (vm) {
      Promise.resolve(vm.stop()).catch(() => {});
      vm = null;
    }
    if (net) {
      try {
        net.close();
      } catch (_) {}
      net = null;
    }
    throw err;
  });
  prewarmPromise = tracked;
  return prewarmPromise;
}

const ATTACH_DIR = "/tmp/vakhta-attach";
const ATTACH_WRITE_CHUNK = 64 * 1024;

function sanitizeAttachName(rawName, fallbackExt = "") {
  const base = String(rawName || "")
    .replace(/^.*[/\\]/, "")
    .replace(/[^A-Za-z0-9._-]+/g, "_")
    .replace(/^\.+/, "")
    .slice(0, 96);
  if (base && base !== "_" && base !== ".") return base;
  return `attachment${fallbackExt}`;
}

async function stageUploadedFiles(msg) {
  const { bootGen, reqId, files } = msg;
  if (
    !vm ||
    bootGen !== activeBootGen ||
    !Array.isArray(files) ||
    files.length === 0
  ) {
    return;
  }
  const kernel = vm;
  const stagedPaths = [];
  try {
    for (const item of files) {
      if (bootGen !== activeBootGen) return;
      const safeName = sanitizeAttachName(item?.name);
      attachFileSeq += 1;
      const dest = `${ATTACH_DIR}/${attachFileSeq}-${safeName}`;
      const bytes =
        item?.bytes instanceof Uint8Array
          ? item.bytes
          : new Uint8Array(item?.bytes || 0);
      const proc = await kernel.spawn(
        "sh",
        [
          "-c",
          `umask 077 && mkdir -p ${ATTACH_DIR} && cat > ${shellSingleQuote(dest)}`,
        ],
        { pty: false },
      );
      proc.stdout?.cancel?.().catch?.(() => {});
      proc.stderr?.cancel?.().catch?.(() => {});
      const writer = proc.stdin.getWriter();
      try {
        for (let off = 0; off < bytes.byteLength; off += ATTACH_WRITE_CHUNK) {
          const end = Math.min(bytes.byteLength, off + ATTACH_WRITE_CHUNK);
          await writer.write(bytes.subarray(off, end));
        }
        await writer.close();
      } catch (err) {
        try {
          await writer.abort(err);
        } catch (_) {}
        throw err;
      }
      const end = await proc.ended;
      if (!end || end.type !== "exit" || end.code !== 0) {
        throw new Error(
          `failed to write ${dest} (${end ? JSON.stringify(end) : "ended"})`,
        );
      }
      stagedPaths.push(dest);
    }
    if (bootGen !== activeBootGen) return;
    self.postMessage({
      type: "files-staged",
      bootGen,
      reqId,
      paths: stagedPaths,
    });
  } catch (err) {
    if (bootGen !== activeBootGen) return;
    self.postMessage({
      type: "files-stage-error",
      bootGen,
      reqId,
      message: err && err.message ? err.message : String(err),
    });
  }
}

async function writeCredFiles(kernel, credFiles) {
  const names = Object.keys(credFiles || {});
  const parts = [
    "umask 077 && mkdir -p /run/vakhta-creds && chmod 0700 /run/vakhta-creds && rm -rf /run/vakhta-creds/*",
  ];
  for (const name of names) {
    if (!/^[A-Za-z0-9._-]+$/.test(name)) continue;
    const raw = String(credFiles[name]);
    if (raw.includes("\0")) {
      const b64 = toBase64(raw);
      parts.push(
        `printf '%s' '${b64}' | /opt/vakhta/bin/base64 -d > '/run/vakhta-creds/${name}'`,
      );
    } else {
      parts.push(
        `printf '%s' ${shellSingleQuote(raw)} > '/run/vakhta-creds/${name}'`,
      );
    }
  }
  const res = await kernel.exec("sh", ["-c", parts.join(" && ")]);
  if (res.exitCode !== 0) {
    throw new Error(
      `stage guest creds failed (${res.exitCode}): ${res.stderr || res.stdout}`,
    );
  }
}

async function startShell(msg) {
  const { bootGen, wsUrl, credFiles, cols, rows, cpus } = msg;
  shellStartRequested = true;
  activeBootGen = bootGen;
  if (activePty) {
    try {
      activePty.kill("SIGTERM");
    } catch (_) {}
    activePty = null;
  }
  pendingPtyInput = "";
  ptyInputFlushing = false;
  try {
    const kernel = await ensureVmBooted(cpus);
    if (bootGen !== activeBootGen) return;
    await stopBackgroundOmpJitWarmup();
    if (bootGen !== activeBootGen) return;
    await writeCredFiles(kernel, credFiles);
    if (bootGen !== activeBootGen) return;
    if (net) {
      net.setWsUrl(wsUrl || null);
    }
    const pty = await kernel.spawn("/opt/vakhta/bin/vakhta-guest-boot", [], {
      cols: cols || 100,
      rows: rows || 30,
      pty: true,
    });
    if (bootGen !== activeBootGen) {
      try {
        pty.kill("SIGTERM");
      } catch (_) {}
      return;
    }
    activePty = pty;
    self.postMessage({
      type: "shell-started",
      bootGen,
      cpus: kernel.stats ? kernel.stats().cpus : undefined,
    });

    const reader = pty.output.getReader();
    try {
      while (bootGen === activeBootGen) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          const copy = new Uint8Array(value.byteLength);
          copy.set(value);
          self.postMessage({ type: "pty-output", bootGen, bytes: copy }, [
            copy.buffer,
          ]);
        }
      }
    } catch (_) {
      // Stream closed on teardown.
    } finally {
      if (bootGen === activeBootGen && activePty === pty) {
        activePty = null;
        self.postMessage({ type: "shell-exited", bootGen });
      }
    }
  } catch (err) {
    if (bootGen !== activeBootGen) return;
    self.postMessage({
      type: "boot-error",
      bootGen,
      message: err && err.message ? err.message : String(err),
    });
  }
}

self.addEventListener("message", (ev) => {
  const msg = ev.data;
  if (!msg || typeof msg !== "object") return;
  switch (msg.type) {
    case "prewarm":
      ensureVmBooted(msg.cpus).catch((err) => {
        prewarmPromise = null;
        self.postMessage({
          type: "prewarm-error",
          message: err && err.message ? err.message : String(err),
        });
      });
      break;
    case "start-shell":
      startShell(msg);
      break;
    case "pty-input":
      if (activePty && typeof msg.data === "string" && msg.data.length > 0) {
        pendingPtyInput += msg.data;
        flushPtyInput();
      }
      break;
    case "pty-resize":
      if (activePty) {
        try {
          activePty.resize(msg.cols, msg.rows);
        } catch (_) {}
      }
      break;
    case "net-hint":
      if (net && typeof net.handleNetworkChange === "function") {
        net.handleNetworkChange(msg.kind);
      }
      break;
    case "stage-files":
      void stageUploadedFiles(msg);
      break;
    case "stop":
      activeBootGen += 1;
      shellStartRequested = false;
      jitWarmupCancel = true;
      jitWarmupPromise = null;
      if (activePty) {
        try {
          activePty.kill("SIGTERM");
        } catch (_) {}
        activePty = null;
      }
      pendingPtyInput = "";
      ptyInputFlushing = false;
      if (net) {
        try {
          net.close();
        } catch (_) {}
        net = null;
      }
      if (vm) {
        Promise.resolve(vm.stop()).catch(() => {});
        vm = null;
      }
      prewarmPromise = null;
      break;
  }
});

if (typeof self.addEventListener === "function") {
  self.addEventListener("online", () => {
    net?.handleNetworkChange?.("online");
  });
  self.addEventListener("offline", () => {
    net?.handleNetworkChange?.("offline");
  });
}
