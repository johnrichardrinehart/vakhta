(() => {
  "use strict";

  const PROFILES_STORAGE_KEY = "vakhta.tabnet.profiles.v1";
  const LAST_PROFILE_KEY = "vakhta.tabnet.lastProfile.v1";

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
    isComposing: false,
  };

  const els = {
    topbar: document.getElementById("topbar"),
    connDot: document.getElementById("connDot"),
    hudTtl: document.getElementById("hudTtl"),
    permsBtn: document.getElementById("permsBtn"),
    permsPopover: document.getElementById("permsPopover"),
    disconnectBtn: document.getElementById("disconnectBtn"),

    onboardView: document.getElementById("onboardView"),
    knockCard: document.getElementById("knockCard"),
    profileSelect: document.getElementById("profileSelect"),
    profileNameInput: document.getElementById("profileNameInput"),
    saveProfileBtn: document.getElementById("saveProfileBtn"),
    deleteProfileBtn: document.getElementById("deleteProfileBtn"),
    profileStatus: document.getElementById("profileStatus"),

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
    terminalInput: document.getElementById("terminalInput"),
    terminalScreen: document.getElementById("terminalScreen"),
  };

  function parseTicketPayload(rawTicket) {
    try {
      const [b64] = rawTicket.split(".");
      if (!b64) return null;
      const padded =
        b64.replace(/-/g, "+").replace(/_/g, "/") +
        "===".slice((b64.length + 3) % 4);
      return JSON.parse(atob(padded));
    } catch (_) {
      return null;
    }
  }

  function formatCompactTtl(ms) {
    const secs = Math.max(0, Math.floor(ms / 1000));
    const h = Math.floor(secs / 3600);
    const m = Math.floor((secs % 3600) / 60);
    const s = secs % 60;
    if (h > 0) {
      return `${h}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
    }
    return `${m}:${String(s).padStart(2, "0")}`;
  }

  // ---- Browser-local Profiles (localStorage) ----

  function loadProfiles() {
    try {
      const raw = localStorage.getItem(PROFILES_STORAGE_KEY);
      const parsed = raw ? JSON.parse(raw) : {};
      return parsed && typeof parsed === "object" && !Array.isArray(parsed)
        ? parsed
        : {};
    } catch (_) {
      return {};
    }
  }

  function saveProfiles(map) {
    try {
      localStorage.setItem(PROFILES_STORAGE_KEY, JSON.stringify(map));
    } catch (_) {}
  }

  function flashProfileStatus(text) {
    els.profileStatus.textContent = text;
    els.profileStatus.hidden = false;
    clearTimeout(flashProfileStatus._t);
    flashProfileStatus._t = setTimeout(() => {
      els.profileStatus.hidden = true;
    }, 2200);
  }

  function getSelectedPermissions() {
    return Array.from(
      els.permCheckboxes.querySelectorAll('input[type="checkbox"]:checked'),
    ).map((cb) => cb.value);
  }

  function setSelectedPermissions(perms) {
    const allowed = new Set(Array.isArray(perms) ? perms : []);
    for (const cb of els.permCheckboxes.querySelectorAll(
      'input[type="checkbox"]',
    )) {
      cb.checked = allowed.has(cb.value);
    }
  }

  function readFormIntoProfile() {
    return {
      name: els.knockNameInput.value,
      ttl: els.knockTtlSelect.value,
      reason: els.knockReasonInput.value,
      sessions: els.knockSessionsInput.value,
      doorbell: els.knockDoorbellInput.value,
      permissions: getSelectedPermissions(),
    };
  }

  function applyProfileToForm(profile) {
    if (!profile || typeof profile !== "object") return;
    if (typeof profile.name === "string") els.knockNameInput.value = profile.name;
    if (typeof profile.ttl === "string") els.knockTtlSelect.value = profile.ttl;
    if (typeof profile.reason === "string")
      els.knockReasonInput.value = profile.reason;
    if (typeof profile.sessions === "string")
      els.knockSessionsInput.value = profile.sessions;
    if (typeof profile.doorbell === "string")
      els.knockDoorbellInput.value = profile.doorbell;
    if (Array.isArray(profile.permissions)) {
      setSelectedPermissions(profile.permissions);
    }
  }

  function renderProfileOptions(selectedName = "") {
    const profiles = loadProfiles();
    const names = Object.keys(profiles).sort((a, b) => a.localeCompare(b));
    els.profileSelect.innerHTML = "";
    const placeholder = document.createElement("option");
    placeholder.value = "";
    placeholder.textContent =
      names.length > 0 ? "Saved profiles…" : "No saved profiles";
    els.profileSelect.appendChild(placeholder);

    for (const name of names) {
      const opt = document.createElement("option");
      opt.value = name;
      opt.textContent = name;
      if (name === selectedName) opt.selected = true;
      els.profileSelect.appendChild(opt);
    }
    els.deleteProfileBtn.disabled = !selectedName || !profiles[selectedName];
  }

  els.profileSelect.addEventListener("change", () => {
    const name = els.profileSelect.value;
    const profiles = loadProfiles();
    els.deleteProfileBtn.disabled = !name || !profiles[name];
    if (!name || !profiles[name]) return;
    els.profileNameInput.value = name;
    applyProfileToForm(profiles[name]);
    try {
      localStorage.setItem(LAST_PROFILE_KEY, name);
    } catch (_) {}
    flashProfileStatus(`Loaded profile "${name}"`);
  });

  els.saveProfileBtn.addEventListener("click", () => {
    const profileName =
      els.profileNameInput.value.trim() ||
      els.profileSelect.value.trim() ||
      els.knockNameInput.value.trim();
    if (!profileName) {
      flashProfileStatus("Enter a profile name first.");
      els.profileNameInput.focus();
      return;
    }
    const profiles = loadProfiles();
    profiles[profileName] = readFormIntoProfile();
    saveProfiles(profiles);
    els.profileNameInput.value = profileName;
    renderProfileOptions(profileName);
    try {
      localStorage.setItem(LAST_PROFILE_KEY, profileName);
    } catch (_) {}
    flashProfileStatus(`Saved profile "${profileName}"`);
  });

  els.deleteProfileBtn.addEventListener("click", () => {
    const name = els.profileSelect.value;
    if (!name) return;
    const profiles = loadProfiles();
    delete profiles[name];
    saveProfiles(profiles);
    if (els.profileNameInput.value.trim() === name) {
      els.profileNameInput.value = "";
    }
    try {
      if (localStorage.getItem(LAST_PROFILE_KEY) === name) {
        localStorage.removeItem(LAST_PROFILE_KEY);
      }
    } catch (_) {}
    renderProfileOptions("");
    flashProfileStatus(`Deleted profile "${name}"`);
  });

  // ---- WASM Blind Relay ----

  async function initWasm() {
    if (typeof Go === "undefined") return null;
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
      return api;
    } catch (_) {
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
        onStatus: () => {},
        onMetrics: () => {},
        onFrame: () => {},
      });
    } else {
      const ws = new WebSocket(wsUrl);
      ws.binaryType = "arraybuffer";
      state.relayHandle = { close: () => ws.close(1000, "tab closed") };
    }
  }

  function startTtlCountdown(expiresAtMs) {
    if (state.ttlTimer) clearInterval(state.ttlTimer);
    if (!expiresAtMs) {
      els.hudTtl.textContent = "";
      return;
    }
    const update = () => {
      const rem = expiresAtMs - Date.now();
      if (rem <= 0) {
        els.hudTtl.textContent = "0:00";
        disconnectSession("Ephemeral shell grant expired.");
        return;
      }
      els.hudTtl.textContent = formatCompactTtl(rem);
    };
    update();
    state.ttlTimer = setInterval(update, 1000);
  }

  // ---- Permissions Popover ----

  function renderPermissionsPopover() {
    const perms = state.knock?.grantedPermissions || [];
    const scope = state.knock?.grantedSessionIds;
    els.permsPopover.innerHTML = "";

    const title = document.createElement("div");
    title.className = "perms-popover-title";
    title.textContent = `Granted Permissions (${perms.length})`;
    els.permsPopover.appendChild(title);

    if (perms.length === 0) {
      const empty = document.createElement("div");
      empty.className = "muted small";
      empty.textContent = "None";
      els.permsPopover.appendChild(empty);
    } else {
      const list = document.createElement("ul");
      list.className = "perms-popover-list";
      for (const perm of perms) {
        const li = document.createElement("li");
        const code = document.createElement("code");
        code.textContent = perm;
        li.appendChild(code);
        list.appendChild(li);
      }
      els.permsPopover.appendChild(list);
    }

    const scopeEl = document.createElement("div");
    scopeEl.className = "perms-popover-meta muted small";
    scopeEl.textContent =
      Array.isArray(scope) && scope.length > 0
        ? `Scope: ${scope.join(", ")}`
        : "Scope: all approver sessions";
    els.permsPopover.appendChild(scopeEl);
  }

  els.permsBtn.addEventListener("click", (ev) => {
    ev.stopPropagation();
    const nextHidden = !els.permsPopover.hidden;
    if (!nextHidden) renderPermissionsPopover();
    els.permsPopover.hidden = nextHidden;
  });

  document.addEventListener("click", (ev) => {
    if (
      !els.permsPopover.hidden &&
      !els.permsPopover.contains(ev.target) &&
      ev.target !== els.permsBtn
    ) {
      els.permsPopover.hidden = true;
    }
  });

  // ---- Interactive VT100 Shell ----

  function focusTerminal() {
    if (els.shellView.hidden) return;
    const target = els.terminalInput || els.terminalScreen;
    try {
      target.focus({ preventScroll: true });
    } catch (_) {
      target.focus();
    }
  }

  function syncViewportHeight() {
    if (window.visualViewport) {
      document.documentElement.style.setProperty(
        "--app-height",
        `${Math.floor(window.visualViewport.height)}px`,
      );
    }
    sendShellResize();
  }

  function estimateTerminalDims() {
    const rect = els.terminalScreen.getBoundingClientRect();
    const cols = Math.max(
      40,
      Math.min(240, Math.floor((rect.width - 20) / 7.6) || 100),
    );
    const rows = Math.max(
      12,
      Math.min(90, Math.floor((rect.height - 16) / 18) || 30),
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

    els.connDot.className = "brand-dot";
    els.connDot.title = "Connecting…";

    const ws = new WebSocket(url);
    state.shellWs = ws;

    ws.addEventListener("open", () => {
      els.connDot.className = "brand-dot live";
      els.connDot.title = "Shell live";
      sendShellResize();
      focusTerminal();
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
        els.connDot.className = "brand-dot err";
        els.connDot.title = "Closed";
        return;
      }
      if (state.knock.expiresAtMs && Date.now() >= state.knock.expiresAtMs) {
        els.connDot.className = "brand-dot err";
        els.connDot.title = "Expired";
        return;
      }
      els.connDot.className = "brand-dot";
      els.connDot.title = `Reconnecting (${graceSecs || 30}s grace)…`;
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
      grantedSessionIds: Array.isArray(reqView.granted_session_ids)
        ? reqView.granted_session_ids
        : null,
      expiresAtMs: reqView.grant_expires_at_ms || 0,
      graceSecs: reqView.reconnect_grace_secs || 30,
    };

    if (reqView.partial_grant_warning) {
      els.partialGrantBanner.hidden = false;
      els.partialGrantBanner.textContent = `⚠ ${reqView.partial_grant_warning}`;
    } else {
      els.partialGrantBanner.hidden = true;
    }

    els.waitingCard.hidden = true;
    els.knockCard.hidden = false;
    els.onboardView.hidden = true;
    els.topbar.hidden = false;
    els.permsPopover.hidden = true;
    els.shellView.hidden = false;
    els.terminalScreen.innerHTML = "";
    state.vt = null;

    let expiresAtMs = reqView.grant_expires_at_ms || 0;
    if (relayTicket) {
      state.ticket = relayTicket;
      state.ticketInfo = parseTicketPayload(relayTicket);
      if (!expiresAtMs && state.ticketInfo?.expires_at_ms) {
        expiresAtMs = state.ticketInfo.expires_at_ms;
      }
      connectBlindRelay();
    }

    renderPermissionsPopover();
    startTtlCountdown(expiresAtMs);
    connectTabShell(
      reqView.request_id,
      grantToken,
      reqView.reconnect_grace_secs || 30,
    );
    focusTerminal();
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
    els.topbar.hidden = true;
    els.permsPopover.hidden = true;
    els.partialGrantBanner.hidden = true;
    els.waitingCard.hidden = true;
    els.knockCard.hidden = false;
    els.onboardView.hidden = false;
    els.connDot.className = "brand-dot";
    if (reasonText) showKnockError(reasonText);
  }

  function showKnockError(msg) {
    els.knockError.hidden = false;
    els.knockError.textContent = msg;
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
    const requested_permissions = getSelectedPermissions();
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

  function handleTerminalKeydown(ev) {
    if (els.shellView.hidden) return;
    if (!state.shellWs || state.shellWs.readyState !== WebSocket.OPEN) return;
    if (ev.key === "Escape" && !els.permsPopover.hidden) {
      els.permsPopover.hidden = true;
      focusTerminal();
      return;
    }
    if (
      ev.isComposing ||
      state.isComposing ||
      ev.key === "Process" ||
      ev.key === "Unidentified" ||
      ev.keyCode === 229
    ) {
      return;
    }
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "v") return;
    if (
      (ev.ctrlKey || ev.metaKey) &&
      ev.key.toLowerCase() === "c" &&
      window.getSelection().toString()
    ) {
      return;
    }
    if (ev.ctrlKey && ev.key.length === 1) {
      const code = ev.key.toUpperCase().charCodeAt(0) - 64;
      if (code >= 1 && code <= 26) {
        ev.preventDefault();
        sendShellInput(String.fromCharCode(code));
        if (els.terminalInput) els.terminalInput.value = "";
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
      ev.preventDefault();
      sendShellInput(special[ev.key]);
      if (els.terminalInput) els.terminalInput.value = "";
    } else if (ev.key.length === 1 && !ev.ctrlKey && !ev.metaKey && !ev.altKey) {
      ev.preventDefault();
      sendShellInput(ev.key);
      if (els.terminalInput) els.terminalInput.value = "";
    }
  }

  if (els.terminalInput) {
    els.terminalInput.addEventListener("keydown", handleTerminalKeydown);

    els.terminalInput.addEventListener("compositionstart", () => {
      state.isComposing = true;
    });

    els.terminalInput.addEventListener("compositionend", () => {
      state.isComposing = false;
      const val = els.terminalInput.value;
      els.terminalInput.value = "";
      if (val) {
        sendShellInput(val.replace(/\r?\n/g, "\r"));
      }
    });

    els.terminalInput.addEventListener("beforeinput", (ev) => {
      if (els.shellView.hidden) return;
      if (!state.shellWs || state.shellWs.readyState !== WebSocket.OPEN) return;
      if (
        ev.inputType === "deleteContentBackward" &&
        els.terminalInput.value === ""
      ) {
        ev.preventDefault();
        sendShellInput("\x7f");
      } else if (
        ev.inputType === "insertLineBreak" ||
        ev.inputType === "insertParagraph"
      ) {
        ev.preventDefault();
        const pending = els.terminalInput.value;
        els.terminalInput.value = "";
        sendShellInput((pending ? pending.replace(/\r?\n/g, "\r") : "") + "\r");
      }
    });

    els.terminalInput.addEventListener("input", (ev) => {
      if (state.isComposing || ev.isComposing) return;
      const val = els.terminalInput.value;
      els.terminalInput.value = "";
      if (val) {
        sendShellInput(val.replace(/\r?\n/g, "\r"));
      }
    });
  }

  document.addEventListener("keydown", (ev) => {
    if (els.shellView.hidden) return;
    if (ev.target === els.terminalInput) return;
    const tag = ev.target?.tagName;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
    handleTerminalKeydown(ev);
  });

  document.addEventListener("paste", (ev) => {
    if (els.shellView.hidden) return;
    if (!state.shellWs || state.shellWs.readyState !== WebSocket.OPEN) return;
    const text = (ev.clipboardData || window.clipboardData).getData("text");
    if (text) {
      ev.preventDefault();
      sendShellInput(text);
      if (els.terminalInput) els.terminalInput.value = "";
    }
  });

  let touchStartPos = null;
  els.shellView.addEventListener(
    "touchstart",
    (ev) => {
      if (ev.touches.length === 1) {
        touchStartPos = {
          x: ev.touches[0].clientX,
          y: ev.touches[0].clientY,
        };
      } else {
        touchStartPos = null;
      }
    },
    { passive: true },
  );

  els.shellView.addEventListener("touchend", (ev) => {
    if (!touchStartPos || ev.changedTouches.length !== 1) return;
    const dx = Math.abs(ev.changedTouches[0].clientX - touchStartPos.x);
    const dy = Math.abs(ev.changedTouches[0].clientY - touchStartPos.y);
    touchStartPos = null;
    if (dx < 12 && dy < 12 && !window.getSelection().toString()) {
      focusTerminal();
    }
  });

  els.shellView.addEventListener("click", () => {
    if (!window.getSelection().toString()) {
      focusTerminal();
    }
  });

  window.addEventListener("resize", () => syncViewportHeight());
  if (window.visualViewport) {
    window.visualViewport.addEventListener("resize", () =>
      syncViewportHeight(),
    );
  }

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

    // Restore saved browser-local profiles and auto-load last used profile.
    let lastProfile = "";
    try {
      lastProfile = localStorage.getItem(LAST_PROFILE_KEY) || "";
    } catch (_) {}
    const profiles = loadProfiles();
    if (lastProfile && profiles[lastProfile]) {
      renderProfileOptions(lastProfile);
      els.profileNameInput.value = lastProfile;
      applyProfileToForm(profiles[lastProfile]);
    } else {
      renderProfileOptions("");
    }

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
