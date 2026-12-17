// Blind WebSocket-to-UDP NetBackend for unkernel.
//
// Bridges the guest Linux kernel's UDP sockets (specifically nebula inside
// unkernel) directly onto vakhta-relay's blind /ws/udp outer wire format:
//   [ipv4: 4 bytes][port: 2 bytes BE][opaque UDP payload]
//
// Non-Nebula direct TCP connections and DNS lookups are refused so all
// control-plane traffic must traverse the guest's encrypted nebula.vakhta TUN.

const OUTER_HEADER_LEN = 6;

function parseIpv4(host) {
  if (typeof host !== "string") return null;
  const parts = host.trim().split(".");
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i += 1) {
    const n = Number(parts[i]);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    out[i] = n;
  }
  return out;
}

export function encodeUdpFrame(host, port, payload) {
  const ip = parseIpv4(host);
  if (!ip) throw new Error(`invalid IPv4 address: ${host}`);
  const frame = new Uint8Array(OUTER_HEADER_LEN + payload.byteLength);
  frame.set(ip, 0);
  frame[4] = (port >> 8) & 0xff;
  frame[5] = port & 0xff;
  frame.set(payload, OUTER_HEADER_LEN);
  return frame;
}

export function decodeUdpFrame(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  if (bytes.byteLength < OUTER_HEADER_LEN) return null;
  const host = `${bytes[0]}.${bytes[1]}.${bytes[2]}.${bytes[3]}`;
  const port = ((bytes[4] << 8) | bytes[5]) >>> 0;
  const payload = bytes.subarray(OUTER_HEADER_LEN);
  return { host, port, payload };
}

export function createVakhtaRelayNetBackend({
  wsUrl = null,
  onStatus = () => {},
} = {}) {
  let currentWsUrl = wsUrl;
  let ws = null;
  let closed = false;
  let reconnectTimer = null;
  const pendingSend = [];
  const flowsByPeer = new Map(); // "ip:port" -> Set<{ onMessage, onClose }>

  function peerKey(host, port) {
    return `${host}:${port}`;
  }

  function ensureSocket() {
    if (closed || !currentWsUrl) return;
    if (
      ws &&
      (ws.readyState === WebSocket.OPEN ||
        ws.readyState === WebSocket.CONNECTING)
    ) {
      return;
    }
    onStatus("connecting");
    const sock = new WebSocket(currentWsUrl);
    sock.binaryType = "arraybuffer";
    ws = sock;

    sock.addEventListener("open", () => {
      if (ws !== sock || closed) return;
      onStatus("open");
      while (pendingSend.length > 0 && sock.readyState === WebSocket.OPEN) {
        const frame = pendingSend.shift();
        try {
          sock.send(frame);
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
      // Copy payload out of the shared ArrayBuffer for each registered flow.
      const copy = new Uint8Array(decoded.payload);
      for (const events of set) {
        try {
          events.onMessage(copy);
        } catch (_) {}
      }
    });

    sock.addEventListener("close", () => {
      if (ws !== sock) return;
      ws = null;
      if (closed) {
        onStatus("closed");
        return;
      }
      onStatus("reconnecting");
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        ensureSocket();
      }, 1500);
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
      if (currentWsUrl === nextUrl && ws) return;
      currentWsUrl = nextUrl || null;
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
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
      if (!ipBytes || !port || closed) {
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
          if (flowClosed || closed) return;
          const bytes =
            data instanceof Uint8Array ? data : new Uint8Array(data);
          const frame = encodeUdpFrame(host, port, bytes);
          if (ws && ws.readyState === WebSocket.OPEN) {
            try {
              ws.send(frame);
            } catch (_) {}
          } else {
            if (pendingSend.length < 64) {
              pendingSend.push(frame);
            }
            ensureSocket();
          }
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
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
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
