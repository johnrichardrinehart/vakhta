(() => {
  "use strict";

  const state = {
    ticket: null,
    ticketInfo: null,
    wasmApi: null,
    relayHandle: null,
    ttlTimer: null,
    knock: null,
    knockSse: null,
    knockTimer: null,
    shellWs: null,
    shellReconnectTimer: null,
    shellExplicitClose: false,
    vt: null,
    ansiState: { bold: false, dim: false, color: "" },
  };

  const els = {
    connDot: document.getElementById("connDot"),
    modeBadge: document.getElementById("modeBadge"),
    wasmBadge: document.getElementById("wasmBadge"),
    hudBar: document.getElementById("hudBar"),
    hudPrincipal: document.getElementById("hudPrincipal"),
    hudRelay: document.getElementById("hudRelay"),
    hudTtl: document.getElementById("hudTtl"),
    disconnectBtn: document.getElementById("disconnectBtn"),

    onboardView: document.getElementById("onboardView"),
    knockCard: document.getElementById("knockCard"),
    knockForm: document.getElementById("knockForm"),
    knockNameInput: document.getElementById("knockNameInput"),
    knockTtlSelect: document.getElementById("knockTtlSelect"),
    knockReasonInput: document.getElementById("knockReasonInput"),
    knockSessionsInput: document.getElementById("knockSessionsInput"),
    doorbellWrap: document.getElementById("doorbellWrap"),
    knockDoorbellInput: document.getElementById("knockDoorbellInput"),
    presetReadOnlyBtn: document.getElementById("presetReadOnlyBtn"),
    presetControlBtn: document.getElementById("presetControlBtn"),
    permCheckboxes: document.getElementById("permCheckboxes"),
    knockSubmitBtn: document.getElementById("knockSubmitBtn"),
    knockError: document.getElementById("knockError"),

    waitingCard: document.getElementById("waitingCard"),
    waitingCountdown: document.getElementById("waitingCountdown"),
    waitingSas: document.getElementById("waitingSas"),
    waitingReqId: document.getElementById("waitingReqId"),
    waitingApproveCmd: document.getElementById("waitingApproveCmd"),
    cancelKnockBtn: document.getElementById("cancelKnockBtn"),
    partialGrantBanner: document.getElementById("partialGrantBanner"),

    shellView: document.getElementById("shellView"),
    shellPane: document.getElementById("shellPane"),
    shellConnBadge: document.getElementById("shellConnBadge"),
    terminalScreen: document.getElementById("terminalScreen"),
    terminalInputBar: document.getElementById("terminalInputBar"),
    terminalCmdInput: document.getElementById("terminalCmdInput"),
    terminalCtrlCBtn: document.getElementById("terminalCtrlCBtn"),
  };

  function parseTicketPayload(rawTicket) {
    try {
      const [b64] = rawTicket.split(".");
      if (!b64) return null;
      const padded =
        b64.replace(/-/g, "+").replace(/_/g, "/") +
        "===".slice((b64.length + 3) % 4);
      const json = atob(padded);
      return JSON.parse(json);
    } catch (_) {
      return null;
    }
  }

  function formatSpiffe(idObj) {
    if (!idObj) return "guest";
    if (typeof idObj === "string") return idObj;
    const p = idObj.principal || {};
    if (p.kind === "guest")
      return `spiffe://${idObj.trust_domain}/guest/${p.guest_id}`;
    if (p.kind === "human")
      return `spiffe://${idObj.trust_domain}/human/${p.user}`;
    return `spiffe://${idObj.trust_domain}/workload`;
  }

  function formatDuration(ms) {
    const secs = Math.max(0, Math.floor(ms / 1000));
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    return `${m}m ${String(s).padStart(2, "0")}s`;
  }

  async function initWasm() {
    if (typeof Go === "undefined") {
      els.wasmBadge.textContent = "WASM fallback (JS)";
      return null;
    }
    try {
      const go = new Go();
      const readyPromise = new Promise((resolve) => {
        window.__vakhtaTabnetReady = (api) => resolve(api);
      });
      const resp = await fetch("/tabnet/tabnet.wasm");
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      let result;
      if (WebAssembly.instantiateStreaming) {
        try {
          result = await WebAssembly.instantiateStreaming(
            resp.clone(),
            go.importObject,
          );
        } catch (_) {
          const bytes = await resp.arrayBuffer();
          result = await WebAssembly.instantiate(bytes, go.importObject);
        }
      } else {
        const bytes = await resp.arrayBuffer();
        result = await WebAssembly.instantiate(bytes, go.importObject);
      }
      go.run(result.instance);
      const api = await Promise.race([
        readyPromise,
        new Promise((_, reject) =>
          setTimeout(() => reject(new Error("WASM init timeout")), 5000),
        ),
      ]);
      state.wasmApi = api;
      els.wasmBadge.textContent = `WASM ${api.version}`;
      els.wasmBadge.className = "pill pill-green";
      return api;
    } catch (_) {
      els.wasmBadge.textContent = "WASM fallback";
      return null;
    }
  }

  function connectBlindRelay() {
    if (!state.ticket) return;
    if (state.relayHandle) {
      try {
        state.relayHandle.close();
      } catch (_) {}
      state.relayHandle = null;
    }
    const wsProto = location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${wsProto}//${location.host}/ws/udp?ticket=${encodeURIComponent(state.ticket)}`;
    const maxBytes =
      (state.ticketInfo && state.ticketInfo.max_bytes) || 16 * 1024 * 1024;

    if (
      state.wasmApi &&
      typeof state.wasmApi.connectBlindRelay === "function"
    ) {
      state.relayHandle = state.wasmApi.connectBlindRelay(wsUrl, maxBytes, {
        onStatus: (st) => {
          els.hudRelay.textContent = `relay: ${st}`;
          if (st === "connected") els.connDot.className = "brand-dot live";
          else if (st === "error") els.connDot.className = "brand-dot err";
        },
        onMetrics: () => {},
        onFrame: () => {},
      });
    } else {
      const ws = new WebSocket(wsUrl);
      ws.binaryType = "arraybuffer";
      ws.addEventListener("open", () => {
        els.hudRelay.textContent = "relay: connected";
        els.connDot.className = "brand-dot live";
      });
      ws.addEventListener("close", (ev) => {
        els.hudRelay.textContent = `relay: closed (${ev.code})`;
      });
      state.relayHandle = { close: () => ws.close(1000, "tab closed") };
    }
  }

  function startTtlCountdown(expiresAtMs) {
    if (state.ttlTimer) clearInterval(state.ttlTimer);
    if (!expiresAtMs) return;
    const update = () => {
      const rem = expiresAtMs - Date.now();
      if (rem <= 0) {
        els.hudTtl.textContent = "expired";
        disconnectSession("Ephemeral shell grant expired.");
        return;
      }
      els.hudTtl.textContent = `TTL ${formatDuration(rem)}`;
    };
    update();
    state.ttlTimer = setInterval(update, 1000);
  }

  function estimateTerminalDims() {
    const rect = els.terminalScreen.getBoundingClientRect();
    const cols = Math.max(
      40,
      Math.min(240, Math.floor((rect.width - 24) / 7.6) || 100),
    );
    const rows = Math.max(
      12,
      Math.min(80, Math.floor((rect.height - 20) / 18) || 30),
    );
    return { cols, rows };
  }

  function ensureVt() {
    if (!state.vt && typeof window.VT100Terminal === "function") {
      const { cols, rows } = estimateTerminalDims();
      state.vt = new window.VT100Terminal(els.terminalScreen, cols, rows);
    }
    return state.vt;
  }

  function appendTerminalAnsi(rawText) {
    const vt = ensureVt();
    if (vt) {
      vt.write(rawText);
      return;
    }
    const cleaned = rawText
      .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
      .replace(/\r\n/g, "\n")
      .replace(/\r/g, "");
    els.terminalScreen.appendChild(document.createTextNode(cleaned));
    els.terminalScreen.scrollTop = els.terminalScreen.scrollHeight;
  }

  function sendShellInput(data) {
    if (!state.shellWs || state.shellWs.readyState !== WebSocket.OPEN) return;
    state.shellWs.send(JSON.stringify({ type: "input", data }));
  }

  function sendShellResize() {
    if (els.shellView.hidden) return;
    const { cols, rows } = estimateTerminalDims();
    const vt = ensureVt();
    if (vt) vt.resize(cols, rows);
    if (!state.shellWs || state.shellWs.readyState !== WebSocket.OPEN) return;
    state.shellWs.send(JSON.stringify({ type: "resize", cols, rows }));
  }

  function closeShellWs(explicit) {
    state.shellExplicitClose = Boolean(explicit);
    if (state.shellReconnectTimer) {
      clearTimeout(state.shellReconnectTimer);
      state.shellReconnectTimer = null;
    }
    if (state.shellWs) {
      try {
        state.shellWs.close(
          explicit ? 1000 : 1001,
          explicit ? "user disconnect" : "closing",
        );
      } catch (_) {}
      state.shellWs = null;
    }
  }

  function connectTabShell(requestId, grantToken, graceSecs) {
    if (!requestId || !grantToken) return;
    closeShellWs(false);
    state.shellExplicitClose = false;

    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const { cols, rows } = estimateTerminalDims();
    const url =
      `${proto}//${location.host}/ws/tabnet/shell` +
      `?request_id=${encodeURIComponent(requestId)}` +
      `&grant_token=${encodeURIComponent(grantToken)}` +
      `&cols=${cols}&rows=${rows}`;

    els.shellConnBadge.className = "pill pill-live";
    els.shellConnBadge.textContent = "connecting…";

    const ws = new WebSocket(url);
    state.shellWs = ws;

    ws.addEventListener("open", () => {
      els.shellConnBadge.className = "pill pill-green";
      els.shellConnBadge.textContent = "shell live";
      els.connDot.className = "brand-dot live";
      sendShellResize();
    });

    ws.addEventListener("message", (ev) => {
      if (typeof ev.data === "string") {
        appendTerminalAnsi(ev.data);
      }
    });

    ws.addEventListener("close", () => {
      if (state.shellWs !== ws) return;
      state.shellWs = null;
      if (state.shellExplicitClose || !state.knock || !state.knock.grantToken) {
        els.shellConnBadge.className = "pill pill-muted";
        els.shellConnBadge.textContent = "closed";
        return;
      }
      if (state.knock.expiresAtMs && Date.now() >= state.knock.expiresAtMs) {
        els.shellConnBadge.className = "pill pill-danger";
        els.shellConnBadge.textContent = "expired";
        return;
      }
      els.shellConnBadge.className = "pill pill-amber";
      els.shellConnBadge.textContent = `reconnecting (${graceSecs || 30}s grace)…`;
      state.shellReconnectTimer = setTimeout(() => {
        if (
          state.knock &&
          state.knock.grantToken &&
          !state.shellExplicitClose
        ) {
          connectTabShell(
            state.knock.requestId,
            state.knock.grantToken,
            graceSecs,
          );
        }
      }, 2000);
    });
  }

  function sendKnockDisconnectBeacon() {
    if (!state.knock || !state.knock.requestId) return;
    const secret = state.knock.grantToken || state.knock.claimSecret;
    if (!secret) return;
    const url = `/v1/tabnet/knock/${encodeURIComponent(state.knock.requestId)}/disconnect?grant_token=${encodeURIComponent(secret)}`;
    if (navigator.sendBeacon) {
      navigator.sendBeacon(url, JSON.stringify({ grant_token: secret }));
    } else {
      fetch(url, { method: "POST", keepalive: true }).catch(() => {});
    }
  }

  function closeKnockWaiting() {
    if (state.knockSse) {
      state.knockSse.close();
      state.knockSse = null;
    }
    if (state.knockTimer) {
      clearInterval(state.knockTimer);
      state.knockTimer = null;
    }
  }

  function enterApprovedKnockSession(reqView, grantToken, relayTicket) {
    closeKnockWaiting();
    state.knock = {
      requestId: reqView.request_id,
      claimSecret: state.knock ? state.knock.claimSecret : null,
      grantToken,
      grantedPermissions: Array.isArray(reqView.granted_permissions)
        ? reqView.granted_permissions
        : [],
      expiresAtMs: reqView.grant_expires_at_ms || 0,
      graceSecs: reqView.reconnect_grace_secs || 30,
    };

    const hasControl = (reqView.granted_permissions || []).some((p) =>
      [
        "session:steer",
        "session:attach_pty",
        "session:create",
        "session:migrate",
        "session:terminate",
      ].includes(p),
    );
    els.modeBadge.textContent = hasControl ? "VIEW + CONTROL" : "READ-ONLY";
    els.modeBadge.className = hasControl ? "pill pill-amber" : "pill";

    if (reqView.partial_grant_warning) {
      els.partialGrantBanner.hidden = false;
      els.partialGrantBanner.textContent = `⚠ ${reqView.partial_grant_warning}`;
    } else {
      els.partialGrantBanner.hidden = true;
    }

    els.waitingCard.hidden = true;
    els.knockCard.hidden = false;
    els.onboardView.hidden = true;
    els.shellView.hidden = false;
    els.hudBar.hidden = false;
    els.terminalScreen.innerHTML = "";
    state.vt = null;
    state.ansiState = { bold: false, dim: false, color: "" };

    let expiresAtMs = reqView.grant_expires_at_ms || 0;
    if (relayTicket) {
      state.ticket = relayTicket;
      state.ticketInfo = parseTicketPayload(relayTicket);
      if (state.ticketInfo) {
        els.hudPrincipal.textContent = formatSpiffe(
          state.ticketInfo.guest_spiffe_id,
        );
        if (!expiresAtMs && state.ticketInfo.expires_at_ms) {
          expiresAtMs = state.ticketInfo.expires_at_ms;
        }
      }
      connectBlindRelay();
    } else {
      els.hudPrincipal.textContent =
        reqView.grant_spiffe_id || reqView.request_id;
    }

    startTtlCountdown(expiresAtMs);
    connectTabShell(
      reqView.request_id,
      grantToken,
      reqView.reconnect_grace_secs || 30,
    );
    els.terminalScreen.focus();
  }

  function disconnectSession(reasonText) {
    closeKnockWaiting();
    closeShellWs(true);
    sendKnockDisconnectBeacon();
    if (state.relayHandle) {
      try {
        state.relayHandle.close();
      } catch (_) {}
      state.relayHandle = null;
    }
    if (state.wasmApi && typeof state.wasmApi.closeAll === "function") {
      try {
        state.wasmApi.closeAll();
      } catch (_) {}
    }
    if (state.ttlTimer) {
      clearInterval(state.ttlTimer);
      state.ttlTimer = null;
    }

    state.ticket = null;
    state.ticketInfo = null;
    state.knock = null;
    state.vt = null;

    els.shellView.hidden = true;
    els.hudBar.hidden = true;
    els.partialGrantBanner.hidden = true;
    els.waitingCard.hidden = true;
    els.knockCard.hidden = false;
    els.onboardView.hidden = false;
    els.connDot.className = "brand-dot";
    els.modeBadge.textContent = "READ-ONLY";
    els.modeBadge.className = "pill";
    if (reasonText) showKnockError(reasonText);
  }

  function showKnockError(msg) {
    els.knockError.hidden = false;
    els.knockError.textContent = msg;
  }

  function setSelectedPermissions(perms) {
    const allowed = new Set(perms);
    for (const cb of els.permCheckboxes.querySelectorAll(
      'input[type="checkbox"]',
    )) {
      cb.checked = allowed.has(cb.value);
    }
  }

  els.presetReadOnlyBtn.addEventListener("click", () => {
    setSelectedPermissions([
      "session:list",
      "session:read_metadata",
      "session:read_transcript",
      "runner:view",
      "search:read",
    ]);
  });

  els.presetControlBtn.addEventListener("click", () => {
    setSelectedPermissions([
      "session:list",
      "session:read_metadata",
      "session:read_transcript",
      "runner:view",
      "search:read",
      "session:steer",
      "session:attach_pty",
      "session:create",
      "session:migrate",
      "session:override",
    ]);
  });

  els.knockForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    els.knockError.hidden = true;
    const requester_name = els.knockNameInput.value.trim();
    const reason = els.knockReasonInput.value.trim();
    const requested_ttl_secs = Number(els.knockTtlSelect.value || 900);
    const rawSessions = els.knockSessionsInput.value.trim();
    const requested_session_ids = rawSessions
      ? rawSessions
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : null;
    const requested_permissions = Array.from(
      els.permCheckboxes.querySelectorAll('input[type="checkbox"]:checked'),
    ).map((cb) => cb.value);
    const doorbell_code = els.knockDoorbellInput.value.trim() || undefined;

    els.knockSubmitBtn.disabled = true;
    try {
      const resp = await fetch("/v1/tabnet/knock", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          requester_name,
          reason,
          requested_ttl_secs,
          requested_session_ids,
          requested_permissions,
          doorbell_code,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showKnockError(data.error || `HTTP ${resp.status}`);
        return;
      }
      const reqView = data.request;
      const claimSecret = data.claim_secret;
      state.knock = {
        requestId: reqView.request_id,
        claimSecret,
        grantToken: null,
        expiresAtMs: reqView.expires_at_ms,
        graceSecs: reqView.reconnect_grace_secs || 30,
      };

      els.knockCard.hidden = true;
      els.waitingCard.hidden = false;
      els.waitingSas.textContent = reqView.sas_code;
      els.waitingReqId.textContent = reqView.request_id;
      els.waitingApproveCmd.textContent = `vakhta tab-requests approve ${reqView.request_id}`;

      const updateWaitTimer = () => {
        const rem = Math.max(
          0,
          Math.floor((reqView.expires_at_ms - Date.now()) / 1000),
        );
        els.waitingCountdown.textContent =
          rem > 0
            ? `Expires in ${Math.floor(rem / 60)}m ${String(rem % 60).padStart(2, "0")}s`
            : "Expired";
      };
      updateWaitTimer();
      state.knockTimer = setInterval(updateWaitTimer, 1000);

      const sseUrl = `/v1/tabnet/knock/${encodeURIComponent(reqView.request_id)}/events?claim_secret=${encodeURIComponent(claimSecret)}`;
      const es = new EventSource(sseUrl);
      state.knockSse = es;
      es.addEventListener("tab_status", (event) => {
        try {
          const payload = JSON.parse(event.data);
          const view = payload.request;
          if (!view) return;
          if (view.status === "approved" && payload.grant_token) {
            enterApprovedKnockSession(
              view,
              payload.grant_token,
              payload.relay_ticket || null,
            );
          } else if (
            view.status === "denied" ||
            view.status === "expired" ||
            view.status === "revoked"
          ) {
            closeKnockWaiting();
            state.knock = null;
            els.waitingCard.hidden = true;
            els.knockCard.hidden = false;
            const detail = view.denied_reason ? `: ${view.denied_reason}` : "";
            showKnockError(
              `Request ${view.request_id} ${view.status}${detail}.`,
            );
          }
        } catch (_) {}
      });
    } catch (err) {
      showKnockError(`Access request failed: ${err.message}`);
    } finally {
      els.knockSubmitBtn.disabled = false;
    }
  });

  els.cancelKnockBtn.addEventListener("click", () => {
    disconnectSession("Cancelled pending access request.");
  });

  els.disconnectBtn.addEventListener("click", () =>
    disconnectSession("Disconnected and wiped ephemeral tab state."),
  );

  els.terminalScreen.addEventListener("keydown", (ev) => {
    if (!state.shellWs || state.shellWs.readyState !== WebSocket.OPEN) return;
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "v") return;
    if (
      (ev.ctrlKey || ev.metaKey) &&
      ev.key.toLowerCase() === "c" &&
      window.getSelection().toString()
    ) {
      return;
    }
    ev.preventDefault();
    if (ev.ctrlKey && ev.key.length === 1) {
      const code = ev.key.toUpperCase().charCodeAt(0) - 64;
      if (code >= 1 && code <= 26) {
        sendShellInput(String.fromCharCode(code));
        return;
      }
    }
    const special = {
      Enter: "\r",
      Backspace: "\x7f",
      Tab: "\t",
      Escape: "\x1b",
      ArrowUp: "\x1b[A",
      ArrowDown: "\x1b[B",
      ArrowRight: "\x1b[C",
      ArrowLeft: "\x1b[D",
      Home: "\x1b[H",
      End: "\x1b[F",
      PageUp: "\x1b[5~",
      PageDown: "\x1b[6~",
      Delete: "\x1b[3~",
    };
    if (special[ev.key]) {
      sendShellInput(special[ev.key]);
    } else if (ev.key.length === 1) {
      sendShellInput(ev.key);
    }
  });

  els.terminalScreen.addEventListener("paste", (ev) => {
    if (!state.shellWs || state.shellWs.readyState !== WebSocket.OPEN) return;
    const text = (ev.clipboardData || window.clipboardData).getData("text");
    if (text) {
      ev.preventDefault();
      sendShellInput(text);
    }
  });

  els.terminalInputBar.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const cmd = els.terminalCmdInput.value;
    els.terminalCmdInput.value = "";
    sendShellInput(`${cmd}\r`);
  });

  els.terminalCtrlCBtn.addEventListener("click", () => sendShellInput("\x03"));

  for (const btn of document.querySelectorAll("[data-shell-cmd]")) {
    btn.addEventListener("click", () => {
      const cmd = btn.getAttribute("data-shell-cmd");
      if (cmd === "clear") {
        if (state.vt) {
          state.vt.reset();
        } else {
          els.terminalScreen.innerHTML = "";
        }
        state.ansiState = { bold: false, dim: false, color: "" };
      }
      if (cmd) sendShellInput(`${cmd}\r`);
      els.terminalScreen.focus();
    });
  }

  window.addEventListener("resize", () => sendShellResize());

  window.addEventListener("pagehide", () => {
    closeKnockWaiting();
    closeShellWs(true);
    sendKnockDisconnectBeacon();
    if (state.relayHandle) {
      try {
        state.relayHandle.close();
      } catch (_) {}
    }
    if (state.wasmApi && typeof state.wasmApi.closeAll === "function") {
      try {
        state.wasmApi.closeAll();
      } catch (_) {}
    }
  });

  async function boot() {
    await initWasm();

    try {
      const cfgResp = await fetch("/v1/tabnet/knock/config");
      if (cfgResp.ok) {
        const cfg = await cfgResp.json();
        els.doorbellWrap.hidden = !cfg.doorbell_required;
      }
    } catch (_) {}

    const querySession = new URLSearchParams(location.search).get("session");
    if (querySession) {
      els.knockSessionsInput.value = querySession;
    }
  }

  boot();
})();
