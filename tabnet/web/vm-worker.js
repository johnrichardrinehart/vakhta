// Dedicated Web Worker hosting unkernel SMP (all available host CPUs up to
// unkernel's MAX_CPUS) off the main UI thread, pre-booted on page load so the
// guest Linux shell starts immediately upon authorization.

import {
  createKernel,
  openDistroDisk,
  MAX_CPUS,
} from "/tabnet/unkernel/web.mjs";
import { createVakhtaRelayNetBackend } from "/tabnet/relay-net.js";

let vm = null;
let net = null;
let activePty = null;
let activeBootGen = 0;
let prewarmPromise = null;

function toBase64(text) {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

async function ensureVmBooted(requestedCpus) {
  if (prewarmPromise) return prewarmPromise;
  prewarmPromise = (async () => {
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
    const disk = await openDistroDisk("/tabnet/vakhta-guest.erofs", {
      prefetch: false,
      ignoreValidator: true,
    });
    vm = await createKernel({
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
    const actualCpus = vm.stats ? vm.stats().cpus : cpuCount;
    self.postMessage({ type: "ready", cpus: actualCpus });
    return vm;
  })();
  return prewarmPromise;
}

async function writeCredFiles(kernel, credFiles) {
  const names = Object.keys(credFiles || {});
  const parts = [
    "rm -rf /run/vakhta-creds/* && mkdir -p /run/vakhta-creds && chmod 0700 /run/vakhta-creds",
  ];
  for (const name of names) {
    if (!/^[A-Za-z0-9._-]+$/.test(name)) continue;
    const b64 = toBase64(String(credFiles[name]));
    parts.push(
      `printf '%s' '${b64}' | /opt/vakhta/bin/base64 -d > '/run/vakhta-creds/${name}' && chmod 0600 '/run/vakhta-creds/${name}'`,
    );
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
  activeBootGen = bootGen;
  if (activePty) {
    try {
      activePty.kill("SIGTERM");
    } catch (_) {}
    activePty = null;
  }
  try {
    const kernel = await ensureVmBooted(cpus);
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
      if (activePty && typeof msg.data === "string") {
        activePty.write(msg.data).catch(() => {});
      }
      break;
    case "pty-resize":
      if (activePty) {
        try {
          activePty.resize(msg.cols, msg.rows);
        } catch (_) {}
      }
      break;
    case "stop":
      activeBootGen += 1;
      if (activePty) {
        try {
          activePty.kill("SIGTERM");
        } catch (_) {}
        activePty = null;
      }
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
