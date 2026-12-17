// Blind WebSocket-to-UDP NetBackend for unkernel.
//
// Bridges the guest Linux kernel's UDP sockets (specifically nebula inside
// unkernel) directly onto vakhta-relay's blind /ws/udp outer wire format:
//   [ipv4: 4 bytes][port: 2 bytes BE][opaque UDP payload]
//
// Non-Nebula direct TCP connections and DNS lookups are refused so all
// control-plane traffic must traverse the guest's encrypted nebula.vakhta TUN.

const OUTER_HEADER_LEN = 6;
export const MAX_UDP_PAYLOAD = 65507;

const BACKOFF_INITIAL_MS = 500;
const BACKOFF_MAX_MS = 5000;
const STABLE_OPEN_MS = 5000;
const MAX_PENDING_SEND = 64;

const CLOSE_CODE_EXPIRED = 4001;
const CLOSE_CODE_QUOTA = 4002;

function parseIpv4(host) {
  if (typeof host !== "string") return null;
  const parts = host.trim().split(".");
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i += 1) {
    if (!/^\d+$/.test(parts[i])) return null;
    const n = Number(parts[i]);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    out[i] = n;
  }
  return out;
}

function isValidPort(port) {
  return Number.isInteger(port) && port > 0 && port <= 65535;
}

export function encodeUdpFrame(host, port, payload) {
  const ip = parseIpv4(host);
  if (!ip) throw new Error(`invalid IPv4 address: ${host}`);
  if (!isValidPort(port)) {
    throw new Error(`invalid UDP port: ${port}`);
  }
  const bytes =
    payload instanceof Uint8Array ? payload : new Uint8Array(payload || 0);
  if (bytes.byteLength > MAX_UDP_PAYLOAD) {
    throw new Error(`UDP payload exceeds ${MAX_UDP_PAYLOAD} bytes`);
  }
  const frame = new Uint8Array(OUTER_HEADER_LEN + bytes.byteLength);
  frame.set(ip, 0);
  frame[4] = (port >> 8) & 0xff;
  frame[5] = port & 0xff;
  frame.set(bytes, OUTER_HEADER_LEN);
  return frame;
}

export function decodeUdpFrame(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  if (bytes.byteLength < OUTER_HEADER_LEN) return null;
  const port = ((bytes[4] << 8) | bytes[5]) >>> 0;
  if (!isValidPort(port)) return null;
  const payload = bytes.subarray(OUTER_HEADER_LEN);
  if (payload.byteLength > MAX_UDP_PAYLOAD) return null;
  const host = `${bytes[0]}.${bytes[1]}.${bytes[2]}.${bytes[3]}`;
  return { host, port, payload };
}

export function createVakhtaRelayNetBackend({
  wsUrl = null,
  onStatus = () => {},
  WebSocketImpl = null,
  backoffInitialMs = BACKOFF_INITIAL_MS,
  backoffMaxMs = BACKOFF_MAX_MS,
  stableOpenMs = STABLE_OPEN_MS,
} = {}) {
  const WsCtor = WebSocketImpl || globalThis.WebSocket;
  let currentWsUrl = wsUrl;
  let ws = null;
  let closed = false;
  let terminalClosed = false;
  let reconnectTimer = null;
  let stableOpenTimer = null;
  let backoffMs = backoffInitialMs;
  const pendingSend = [];
  const flowsByPeer = new Map(); // "ip:port" -> Set<{ onMessage, onClose }>

  function peerKey(host, port) {
    return `${host}:${port}`;
  }

  function clearTimers() {
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (stableOpenTimer) {
      clearTimeout(stableOpenTimer);
      stableOpenTimer = null;
    }
  }

  function ensureSocket() {
    if (closed || terminalClosed || !currentWsUrl) return;
    if (
      ws &&
      (ws.readyState === WsCtor.OPEN || ws.readyState === WsCtor.CONNECTING)
    ) {
      return;
    }
    onStatus("connecting");
    const sock = new WsCtor(currentWsUrl);
    sock.binaryType = "arraybuffer";
    ws = sock;

    sock.addEventListener("open", () => {
      if (ws !== sock || closed) return;
      onStatus("open");
      if (stableOpenTimer) clearTimeout(stableOpenTimer);
      stableOpenTimer = setTimeout(() => {
        stableOpenTimer = null;
        if (ws === sock && !closed) {
          backoffMs = backoffInitialMs;
        }
      }, stableOpenMs);
      while (pendingSend.length > 0 && sock.readyState === WsCtor.OPEN) {
        const frame = pendingSend[0];
        try {
          sock.send(frame);
          pendingSend.shift();
        } catch (_) {
          break;
        }
      }
    });

    sock.addEventListener("message", (ev) => {
      if (ws !== sock || closed) return;
      if (!(ev.data instanceof ArrayBuffer)) return;
      const decoded = decodeUdpFrame(ev.data);
      if (!decoded) return;
      const key = peerKey(decoded.host, decoded.port);
      const set = flowsByPeer.get(key);
      if (!set || set.size === 0) return;
      if (set.size === 1) {
        const [events] = set;
        try {
          events.onMessage(decoded.payload);
        } catch (_) {}
      } else {
        for (const events of set) {
          try {
            events.onMessage(new Uint8Array(decoded.payload));
          } catch (_) {}
        }
      }
    });

    sock.addEventListener("close", (ev) => {
      if (ws !== sock) return;
      ws = null;
      if (stableOpenTimer) {
        clearTimeout(stableOpenTimer);
        stableOpenTimer = null;
      }
      if (closed) {
        onStatus("closed");
        return;
      }
      const code = ev?.code;
      if (code === CLOSE_CODE_EXPIRED || code === CLOSE_CODE_QUOTA) {
        terminalClosed = true;
        pendingSend.length = 0;
        onStatus(code === CLOSE_CODE_EXPIRED ? "expired" : "quota");
        return;
      }
      const delay = backoffMs;
      backoffMs = Math.min(backoffMaxMs, backoffMs * 2);
      onStatus("reconnecting");
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        ensureSocket();
      }, delay);
    });

    sock.addEventListener("error", () => {
      // Close event handles reconnect cleanly.
    });
  }

  if (currentWsUrl) {
    ensureSocket();
  }

  return {
    setWsUrl(nextUrl) {
      if (closed) return;
      if (currentWsUrl === nextUrl && ws && !terminalClosed) return;
      currentWsUrl = nextUrl || null;
      terminalClosed = false;
      backoffMs = backoffInitialMs;
      pendingSend.length = 0;
      clearTimers();
      if (ws) {
        const old = ws;
        ws = null;
        try {
          old.close(1000, "reconfiguring relay");
        } catch (_) {}
      }
      if (currentWsUrl) {
        ensureSocket();
      }
    },

    connect(_addr, events) {
      queueMicrotask(() => {
        const err = new Error(
          "direct egress disabled: use the nebula.vakhta VPN interface",
        );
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

    lookup(_name) {
      return Promise.resolve([]);
    },

    udp(addr, events) {
      const host = typeof addr === "string" ? addr : addr?.host;
      const port = typeof addr === "object" ? addr?.port : 0;
      const ipBytes = parseIpv4(host);
      if (!ipBytes || !isValidPort(port) || closed) {
        queueMicrotask(() => {
          const err = new Error("ECONNREFUSED");
          err.code = "ECONNREFUSED";
          events.onClose(err);
        });
        return { send() {}, close() {} };
      }

      const key = peerKey(host, port);
      let set = flowsByPeer.get(key);
      if (!set) {
        set = new Set();
        flowsByPeer.set(key, set);
      }
      set.add(events);
      ensureSocket();

      let flowClosed = false;
      return {
        send(data) {
          if (flowClosed || closed || terminalClosed) return;
          const bytes =
            data instanceof Uint8Array ? data : new Uint8Array(data);
          if (bytes.byteLength > MAX_UDP_PAYLOAD) return;
          const frame = encodeUdpFrame(host, port, bytes);
          if (ws && ws.readyState === WsCtor.OPEN) {
            try {
              ws.send(frame);
              return;
            } catch (_) {
              // Queue below so transient send errors do not drop the frame.
            }
          }
          if (pendingSend.length < MAX_PENDING_SEND) {
            pendingSend.push(frame);
          }
          ensureSocket();
        },
        close() {
          if (flowClosed) return;
          flowClosed = true;
          const current = flowsByPeer.get(key);
          if (current) {
            current.delete(events);
            if (current.size === 0) flowsByPeer.delete(key);
          }
        },
      };
    },

    close() {
      closed = true;
      clearTimers();
      pendingSend.length = 0;
      for (const set of flowsByPeer.values()) {
        for (const events of set) {
          try {
            events.onClose(null);
          } catch (_) {}
        }
      }
      flowsByPeer.clear();
      if (ws) {
        try {
          ws.close(1000, "unkernel closed");
        } catch (_) {}
        ws = null;
      }
    },
  };
}
