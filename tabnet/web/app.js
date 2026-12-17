(() => {
  "use strict";

  const PROFILES_STORAGE_KEY = "vakhta.tabnet.profiles.v1";
  const LAST_PROFILE_KEY = "vakhta.tabnet.lastProfile.v1";

  const state = {
    ticket: null,
    ticketInfo: null,
    ttlTimer: null,
    knock: null,
    knockSse: null,
    knockTimer: null,
    guestWorker: null,
    guestWorkerReady: false,
    guestShellActive: false,
    guestDecoder: null,
    guestBootGen: 0,
    vt: null,
    isComposing: false,
    lastComposedValue: "",
    ctrlArmed: false,
    altArmed: false,
    lastSentCols: 0,
    lastSentRows: 0,
    resizeTimer: null,
    glyphMetrics: null,
  };

  const els = {
    topbar: document.getElementById("topbar"),
    connDot: document.getElementById("connDot"),
    hudTtl: document.getElementById("hudTtl"),
    hudVersion: document.getElementById("hudVersion"),
    hudConnState: document.getElementById("hudConnState"),
    attachFileBtn: document.getElementById("attachFileBtn"),
    attachFileInput: document.getElementById("attachFileInput"),
    permsBtn: document.getElementById("permsBtn"),
    permsPopover: document.getElementById("permsPopover"),
    disconnectBtn: document.getElementById("disconnectBtn"),

    onboardView: document.getElementById("onboardView"),
    knockCard: document.getElementById("knockCard"),
    onboardVersion: document.getElementById("onboardVersion"),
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
    mobileKeysBar: document.getElementById("mobileKeysBar"),
    mkeyCtrl: document.getElementById("mkeyCtrl"),
    mkeyAlt: document.getElementById("mkeyAlt"),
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
    if (typeof profile.name === "string")
      els.knockNameInput.value = profile.name;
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

  function setConnStatus(mode, label) {
    if (mode === "live") {
      els.connDot.className = "brand-dot live";
      els.connDot.title = "Shell live";
      if (els.hudConnState) {
        els.hudConnState.hidden = true;
        els.hudConnState.textContent = "";
        els.hudConnState.className = "hud-conn-state";
      }
      return;
    }
    if (mode === "err") {
      els.connDot.className = "brand-dot err";
      els.connDot.title = label || "Disconnected";
      if (els.hudConnState) {
        els.hudConnState.hidden = false;
        els.hudConnState.textContent = label || "Disconnected";
        els.hudConnState.className = "hud-conn-state err";
      }
      return;
    }
    els.connDot.className = "brand-dot";
    els.connDot.title = label || "Connecting…";
    if (els.hudConnState) {
      els.hudConnState.hidden = false;
      els.hudConnState.textContent = label || "Connecting…";
      els.hudConnState.className = "hud-conn-state";
    }
  }

  function syncModifierUi() {
    if (els.mkeyCtrl) {
      els.mkeyCtrl.classList.toggle("active", state.ctrlArmed);
      els.mkeyCtrl.setAttribute("aria-pressed", String(state.ctrlArmed));
    }
    if (els.mkeyAlt) {
      els.mkeyAlt.classList.toggle("active", state.altArmed);
      els.mkeyAlt.setAttribute("aria-pressed", String(state.altArmed));
    }
  }

  function resetInputBuffer() {
    if (els.terminalInput) els.terminalInput.value = "";
    state.lastComposedValue = "";
  }

  function applyArmedModifiersToText(text) {
    if (!text) return "";
    if (!state.ctrlArmed && !state.altArmed) return text;

    const first = text[0];
    const rest = text.slice(1);
    let prefix = first;

    if (state.ctrlArmed) {
      const upper = first.toUpperCase();
      const code = upper.charCodeAt(0);
      if (code >= 64 && code <= 95) {
        prefix = String.fromCharCode(code - 64);
      } else if (first === " ") {
        prefix = "\x00";
      } else if (first === "?") {
        prefix = "\x7f";
      }
      state.ctrlArmed = false;
    }
    if (state.altArmed) {
      prefix = `\x1b${prefix}`;
      state.altArmed = false;
    }
    syncModifierUi();
    return prefix + rest;
  }

  function flushTerminalInputDiff(forceReset) {
    if (!els.terminalInput) return;
    const current = els.terminalInput.value;
    const prev = state.lastComposedValue;

    let common = 0;
    const maxLen = Math.min(prev.length, current.length);
    while (common < maxLen && prev[common] === current[common]) {
      common += 1;
    }
    const deletedCount = prev.length - common;
    const inserted = current.slice(common);

    if (deletedCount > 0) {
      sendShellInput("\x7f".repeat(deletedCount));
    }
    if (inserted) {
      const normalized = inserted.replace(/\r?\n/g, "\r");
      sendShellInput(applyArmedModifiersToText(normalized));
    }

    if (forceReset || !state.isComposing) {
      resetInputBuffer();
    } else {
      state.lastComposedValue = current;
    }
  }

  function focusTerminal() {
    if (els.shellView.hidden) return;
    const target = els.terminalInput || els.terminalScreen;
    try {
      target.focus({ preventScroll: true });
    } catch (_) {
      target.focus();
    }
  }

  function scheduleShellResize(delayMs = 60) {
    if (state.resizeTimer) clearTimeout(state.resizeTimer);
    state.resizeTimer = setTimeout(() => {
      state.resizeTimer = null;
      sendShellResize();
    }, delayMs);
  }

  function syncViewportHeight(immediate = false) {
    if (window.visualViewport) {
      document.documentElement.style.setProperty(
        "--app-height",
        `${Math.floor(window.visualViewport.height)}px`,
      );
    }
    if (immediate) {
      if (state.resizeTimer) {
        clearTimeout(state.resizeTimer);
        state.resizeTimer = null;
      }
      sendShellResize();
    } else {
      scheduleShellResize(60);
    }
  }

  function measureGlyphMetrics() {
    if (state.glyphMetrics) return state.glyphMetrics;
    const fallback = { width: 7.6, height: 18 };
    if (!els.terminalScreen || els.shellView.hidden) return fallback;
    try {
      const probe = document.createElement("span");
      probe.textContent = "MMMMMMMMMM";
      probe.style.position = "absolute";
      probe.style.visibility = "hidden";
      probe.style.pointerEvents = "none";
      probe.style.whiteSpace = "pre";
      probe.style.padding = "0";
      probe.style.margin = "0";
      probe.style.border = "0";
      probe.style.lineHeight = "1.42";
      els.terminalScreen.appendChild(probe);
      const rect = probe.getBoundingClientRect();
      probe.remove();
      const width = rect.width / 10;
      const height = rect.height;
      if (
        Number.isFinite(width) &&
        width >= 4 &&
        width <= 30 &&
        Number.isFinite(height) &&
        height >= 8 &&
        height <= 48
      ) {
        state.glyphMetrics = { width, height };
        return state.glyphMetrics;
      }
    } catch (_) {}
    return fallback;
  }

  function estimateTerminalDims() {
    const rect = els.terminalScreen.getBoundingClientRect();
    // Use clientWidth/clientHeight so vertical scrollbars never cause cols/rows
    // to overshoot and clip right-edge TUI content behind the scrollbar.
    const innerW = els.terminalScreen.clientWidth || rect.width;
    const innerH = els.terminalScreen.clientHeight || rect.height;
    const glyph = measureGlyphMetrics();
    let padX = 20;
    let padY = 16;
    try {
      const cs = getComputedStyle(els.terminalScreen);
      const px =
        (parseFloat(cs.paddingLeft) || 0) + (parseFloat(cs.paddingRight) || 0);
      const py =
        (parseFloat(cs.paddingTop) || 0) + (parseFloat(cs.paddingBottom) || 0);
      if (px > 0) padX = px;
      if (py > 0) padY = py;
    } catch (_) {}
    const cols = Math.max(
      40,
      Math.min(240, Math.floor((innerW - padX) / glyph.width) || 100),
    );
    const rows = Math.max(
      12,
      Math.min(90, Math.floor((innerH - padY) / glyph.height) || 30),
    );
    return { cols, rows };
  }

  function ensureVt() {
    if (!state.vt && typeof window.VT100Terminal === "function") {
      const { cols, rows } = estimateTerminalDims();
      state.vt = new window.VT100Terminal(els.terminalScreen, cols, rows, {
        onReply: (reply) => sendShellInput(reply, { predict: false }),
      });
    }
    return state.vt;
  }

  function appendTerminalAnsi(rawText) {
    const vt = ensureVt();
    if (vt) {
      vt.write(rawText);
      if (typeof vt.flushImmediate === "function") {
        vt.flushImmediate();
      }
      return;
    }
    const cleaned = rawText
      .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
      .replace(/\r\n/g, "\n")
      .replace(/\r/g, "");
    els.terminalScreen.appendChild(document.createTextNode(cleaned));
    els.terminalScreen.scrollTop = els.terminalScreen.scrollHeight;
  }

  function sendShellInput(data, options = {}) {
    if (!state.guestWorker || !state.guestShellActive) return;
    state.guestWorker.postMessage({ type: "pty-input", data });
    if (
      options.predict !== false &&
      state.vt &&
      typeof state.vt.predictInput === "function"
    ) {
      state.vt.predictInput(data);
    }
    if (
      options.predict !== false &&
      state.vt &&
      typeof state.vt.scrollToBottom === "function"
    ) {
      state.vt.scrollToBottom();
    }
  }

  function sendShellResize(force = false) {
    if (els.shellView.hidden) return;
    const { cols, rows } = estimateTerminalDims();
    const vt = ensureVt();
    if (vt) vt.resize(cols, rows);
    if (!state.guestWorker || !state.guestShellActive) return;
    if (!force && cols === state.lastSentCols && rows === state.lastSentRows) {
      return;
    }
    state.lastSentCols = cols;
    state.lastSentRows = rows;
    state.guestWorker.postMessage({ type: "pty-resize", cols, rows });
  }

  function ensureGuestWorker() {
    if (state.guestWorker) return state.guestWorker;
    const worker = new Worker("/tabnet/vm-worker.js", { type: "module" });
    state.guestWorker = worker;
    state.guestWorkerReady = false;
    state.guestShellActive = false;

    worker.addEventListener("message", (ev) => {
      if (state.guestWorker !== worker) return;
      const msg = ev.data;
      if (!msg || typeof msg !== "object") return;
      switch (msg.type) {
        case "ready":
          state.guestWorkerReady = true;
          break;
        case "net-status":
          if (msg.bootGen !== state.guestBootGen) return;
          if (msg.status === "offline") {
            setConnStatus("pending", "Offline — waiting for network…");
          } else if (msg.status === "reconnecting") {
            setConnStatus("pending", "Relay reconnecting…");
          } else if (msg.status === "expired") {
            setConnStatus("err", "Relay ticket expired");
          } else if (msg.status === "quota") {
            setConnStatus("err", "Relay quota exceeded");
          } else if (msg.status === "open" && state.guestShellActive) {
            setConnStatus("live");
          }
          break;
        case "shell-started":
          if (msg.bootGen !== state.guestBootGen) return;
          state.guestShellActive = true;
          state.lastSentCols = 0;
          state.lastSentRows = 0;
          state.guestDecoder = new TextDecoder("utf-8", { fatal: false });
          if (state.ticket) {
            setConnStatus("live");
          } else {
            setConnStatus("err", "Local (offline)");
          }
          sendShellResize(true);
          focusTerminal();
          break;
        case "pty-output":
          if (msg.bootGen !== state.guestBootGen) return;
          if (msg.bytes && msg.bytes.byteLength > 0) {
            if (!state.guestDecoder) {
              state.guestDecoder = new TextDecoder("utf-8", { fatal: false });
            }
            appendTerminalAnsi(
              state.guestDecoder.decode(msg.bytes, { stream: true }),
            );
          }
          break;
        case "shell-exited":
          if (msg.bootGen !== state.guestBootGen) return;
          state.guestShellActive = false;
          if (state.guestDecoder) {
            const tail = state.guestDecoder.decode();
            if (tail) appendTerminalAnsi(tail);
            state.guestDecoder = null;
          }
          disconnectSession(
            "Shell exited. Press Ctrl+W to close this tab if your browser blocks automatic tab close.",
          );
          window.close();
          break;
        case "files-staged":
          if (msg.bootGen !== state.guestBootGen) return;
          if (Array.isArray(msg.paths) && msg.paths.length > 0) {
            const joined = msg.paths.join(" ");
            const payload = state.vt?.bracketedPaste
              ? `\x1b[200~${joined}\x1b[201~`
              : `${joined} `;
            sendShellInput(payload, { predict: false });
          }
          if (state.guestShellActive && state.ticket) {
            setConnStatus("live");
          }
          focusTerminal();
          break;
        case "files-stage-error":
          if (msg.bootGen !== state.guestBootGen) return;
          setConnStatus("err", `Attach failed: ${msg.message || "error"}`);
          setTimeout(() => {
            if (state.guestShellActive && state.ticket) setConnStatus("live");
          }, 3500);
          break;
        case "boot-error":
          if (msg.bootGen !== state.guestBootGen) return;
          state.guestShellActive = false;
          setConnStatus("err", "Boot failed");
          appendTerminalAnsi(
            `\x1b[31m[vakhta] In-tab Linux boot failed: ${msg.message || "unknown error"}\x1b[0m\r\n`,
          );
          break;
      }
    });

    worker.addEventListener("error", (ev) => {
      if (state.guestWorker !== worker) return;
      state.guestWorker = null;
      state.guestWorkerReady = false;
      if (state.guestShellActive) {
        state.guestShellActive = false;
        setConnStatus("err", "Boot failed");
        appendTerminalAnsi(
          `\x1b[31m[vakhta] In-tab Linux worker error: ${ev.message || "worker failed"}\x1b[0m\r\n`,
        );
      }
    });

    worker.postMessage({
      type: "prewarm",
      cpus: navigator.hardwareConcurrency || 4,
    });
    return worker;
  }

  function closeGuestVm(shouldPrewarm = false) {
    state.guestBootGen += 1;
    state.guestShellActive = false;
    state.guestDecoder = null;
    state.lastSentCols = 0;
    state.lastSentRows = 0;
    const worker = state.guestWorker;
    state.guestWorker = null;
    state.guestWorkerReady = false;
    if (worker) {
      try {
        worker.postMessage({ type: "stop" });
      } catch (_) {}
      try {
        worker.terminate();
      } catch (_) {}
    }
    if (shouldPrewarm) {
      try {
        ensureGuestWorker();
      } catch (_) {}
    }
  }

  function buildGuestEnvScript(creds, requestId) {
    const serverUrl =
      creds.control_plane_url ||
      (creds.nebula && creds.nebula.control_plane_url) ||
      "https://10.78.0.1:8443";
    const lines = [
      `export VAKHTA_SERVER_URL=${JSON.stringify(serverUrl)}`,
      `export VAKHTA_TAB_GRANT_ID=${JSON.stringify(requestId)}`,
      `export VAKHTA_AUTO_SESSION="1"`,
    ];
    if (creds.ca_cert_pem) {
      lines.push(`export VAKHTA_TLS_CA="/run/vakhta/ca.pem"`);
    }
    if (creds.client_cert_pem && creds.client_key_pem) {
      lines.push(`export VAKHTA_TLS_CERT="/run/vakhta/client.pem"`);
      lines.push(`export VAKHTA_TLS_KEY="/run/vakhta/client.key"`);
    } else if (creds.spiffe_id) {
      lines.push(`export VAKHTA_SPIFFE_ID=${JSON.stringify(creds.spiffe_id)}`);
    }
    return `${lines.join("\n")}\n`;
  }

  async function bootInTabLinux(requestId, grantToken, fallbackRelayTicket) {
    if (!requestId || !grantToken) return;
    state.guestBootGen += 1;
    state.guestShellActive = false;
    state.guestDecoder = null;
    const bootGen = state.guestBootGen;
    const worker = ensureGuestWorker();

    setConnStatus("pending", "Fetching credentials…");
    appendTerminalAnsi(
      "\x1b[2m[vakhta] Fetching ephemeral SPIFFE + Nebula VPN credentials…\x1b[0m\r\n",
    );

    let creds = null;
    let credsFailureNote = null;
    try {
      const resp = await fetch(
        `/v1/tabnet/knock/${encodeURIComponent(requestId)}/credentials`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Tab-Grant-Token": grantToken,
          },
          body: JSON.stringify({ grant_token: grantToken }),
        },
      );
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || `HTTP ${resp.status}`);
      }
      creds = data;
    } catch (err) {
      if (bootGen !== state.guestBootGen) return;
      credsFailureNote = `Credential fetch failed (${err.message || err}); running local shell offline.`;
    }

    if (bootGen !== state.guestBootGen) return;

    const relayTicket = (creds && creds.relay_ticket) || fallbackRelayTicket;
    if (relayTicket) {
      state.ticket = relayTicket;
      state.ticketInfo = parseTicketPayload(relayTicket);
    }

    const wsProto = location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl =
      creds && relayTicket
        ? `${wsProto}//${location.host}/ws/udp?ticket=${encodeURIComponent(relayTicket)}`
        : null;

    setConnStatus("pending", "Starting Linux…");
    if (!state.guestWorkerReady) {
      appendTerminalAnsi(
        "\x1b[2m[vakhta] Booting in-tab Linux (unkernel SMP)…\x1b[0m\r\n",
      );
    }

    const credFiles = {};
    if (creds) {
      credFiles["env.sh"] = buildGuestEnvScript(creds, requestId);
      if (creds.ca_cert_pem) credFiles["ca.pem"] = creds.ca_cert_pem;
      if (creds.client_cert_pem)
        credFiles["client.pem"] = creds.client_cert_pem;
      if (creds.client_key_pem) credFiles["client.key"] = creds.client_key_pem;
      if (creds.nebula && creds.nebula.config_yaml) {
        credFiles["nebula.yml"] = creds.nebula.config_yaml;
      }
    }
    if (credsFailureNote) {
      credFiles["motd.txt"] = credsFailureNote;
    }

    const { cols, rows } = estimateTerminalDims();
    worker.postMessage({
      type: "start-shell",
      bootGen,
      wsUrl,
      credFiles,
      cols,
      rows,
      cpus: navigator.hardwareConcurrency || 4,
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
    }

    state.ctrlArmed = false;
    state.altArmed = false;
    syncModifierUi();
    resetInputBuffer();
    renderPermissionsPopover();
    startTtlCountdown(expiresAtMs);
    bootInTabLinux(reqView.request_id, grantToken, relayTicket);
    syncViewportHeight(true);
    focusTerminal();
  }

  function disconnectSession(reasonText) {
    closeKnockWaiting();
    closeGuestVm(true);
    sendKnockDisconnectBeacon();
    if (state.ttlTimer) {
      clearInterval(state.ttlTimer);
      state.ttlTimer = null;
    }
    if (state.resizeTimer) {
      clearTimeout(state.resizeTimer);
      state.resizeTimer = null;
    }

    state.ticket = null;
    state.ticketInfo = null;
    state.knock = null;
    state.vt = null;
    state.ctrlArmed = false;
    state.altArmed = false;
    syncModifierUi();
    resetInputBuffer();

    els.shellView.hidden = true;
    els.topbar.hidden = true;
    els.permsPopover.hidden = true;
    els.partialGrantBanner.hidden = true;
    els.waitingCard.hidden = true;
    els.knockCard.hidden = false;
    els.onboardView.hidden = false;
    setConnStatus("pending", "");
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
    if (!state.guestShellActive) return;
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
    const encodeKey =
      window.VT100Terminal?.encodeKey || window.encodeTerminalKey;
    if (typeof encodeKey === "function") {
      const seq = encodeKey(ev, {
        ctrlArmed: state.ctrlArmed,
        altArmed: state.altArmed,
        kittyKeyboardFlags: state.vt?.kittyKeyboardFlags || 0,
        modifyOtherKeys: state.vt?.modifyOtherKeys || 0,
        appCursorKeys: Boolean(state.vt?.appCursorKeys),
      });
      if (seq !== null) {
        ev.preventDefault();
        if (state.ctrlArmed || state.altArmed) {
          state.ctrlArmed = false;
          state.altArmed = false;
          syncModifierUi();
        }
        sendShellInput(seq);
        resetInputBuffer();
      }
      return;
    }
  }

  if (els.terminalInput) {
    els.terminalInput.addEventListener("keydown", handleTerminalKeydown);

    els.terminalInput.addEventListener("compositionstart", () => {
      state.isComposing = true;
      state.lastComposedValue = els.terminalInput.value;
    });

    els.terminalInput.addEventListener("compositionend", () => {
      state.isComposing = false;
      flushTerminalInputDiff(true);
    });

    els.terminalInput.addEventListener("beforeinput", (ev) => {
      if (els.shellView.hidden) return;
      if (!state.guestShellActive) return;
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
        flushTerminalInputDiff(true);
        sendShellInput("\r");
      }
    });

    els.terminalInput.addEventListener("input", () => {
      if (els.shellView.hidden) return;
      flushTerminalInputDiff(false);
    });
  }

  const MOBILE_KEY_SEQS = {
    esc: "\x1b",
    tab: "\t",
    "ctrl-c": "\x03",
    "ctrl-d": "\x04",
    up: "\x1b[A",
    down: "\x1b[B",
    left: "\x1b[D",
    right: "\x1b[C",
    home: "\x1b[H",
    end: "\x1b[F",
    pgup: "\x1b[5~",
    pgdn: "\x1b[6~",
    "/": "/",
    "-": "-",
    "|": "|",
    "~": "~",
  };

  if (els.mobileKeysBar) {
    els.mobileKeysBar.addEventListener("pointerdown", (ev) => {
      const btn = ev.target.closest("button.mkey");
      if (!btn) return;
      // Keep focus in #terminalInput so tapping extra keys never dismisses the soft keyboard.
      ev.preventDefault();
    });

    els.mobileKeysBar.addEventListener("click", (ev) => {
      const btn = ev.target.closest("button.mkey");
      if (!btn) return;
      ev.preventDefault();
      ev.stopPropagation();

      const mod = btn.dataset.mod;
      if (mod === "ctrl") {
        state.ctrlArmed = !state.ctrlArmed;
        if (state.ctrlArmed && !state.isComposing) resetInputBuffer();
        syncModifierUi();
        focusTerminal();
        return;
      }
      if (mod === "alt") {
        state.altArmed = !state.altArmed;
        if (state.altArmed && !state.isComposing) resetInputBuffer();
        syncModifierUi();
        focusTerminal();
        return;
      }

      const keyName = btn.dataset.key;
      const seq = keyName ? MOBILE_KEY_SEQS[keyName] : null;
      if (seq) {
        if (state.isComposing) {
          flushTerminalInputDiff(true);
          state.isComposing = false;
        }
        sendShellInput(applyArmedModifiersToText(seq));
      }
      focusTerminal();
    });
  }

  document.addEventListener("keydown", (ev) => {
    if (els.shellView.hidden) return;
    if (ev.target === els.terminalInput) return;
    const tag = ev.target?.tagName;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
    handleTerminalKeydown(ev);
  });

  const MAX_ATTACH_FILE_BYTES = 50 * 1024 * 1024;
  const MAX_ATTACH_TOTAL_BYTES = 100 * 1024 * 1024;
  let attachReqSeq = 0;

  function extFromMime(mime) {
    const map = {
      "image/png": ".png",
      "image/jpeg": ".jpg",
      "image/gif": ".gif",
      "image/webp": ".webp",
      "image/svg+xml": ".svg",
      "video/mp4": ".mp4",
      "video/webm": ".webm",
      "video/quicktime": ".mov",
      "application/pdf": ".pdf",
      "text/plain": ".txt",
    };
    return map[String(mime || "").toLowerCase()] || "";
  }

  async function stageAndPasteFiles(fileList) {
    if (!state.guestWorker || !state.guestShellActive) return;
    const files = Array.from(fileList || []).filter(Boolean);
    if (files.length === 0) return;
    let totalBytes = 0;
    const payload = [];
    const transfers = [];
    for (const file of files) {
      if (file.size > MAX_ATTACH_FILE_BYTES) {
        setConnStatus(
          "err",
          `File too large (>50 MiB): ${file.name || "file"}`,
        );
        setTimeout(() => {
          if (state.guestShellActive && state.ticket) setConnStatus("live");
        }, 3500);
        return;
      }
      totalBytes += file.size;
      if (totalBytes > MAX_ATTACH_TOTAL_BYTES) {
        setConnStatus("err", "Total attachment size exceeds 100 MiB");
        setTimeout(() => {
          if (state.guestShellActive && state.ticket) setConnStatus("live");
        }, 3500);
        return;
      }
      const ext = extFromMime(file.type);
      const name =
        file.name && file.name.trim()
          ? file.name.trim()
          : `clipboard${ext || ".bin"}`;
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      payload.push({ name, bytes });
      transfers.push(buf);
    }
    attachReqSeq += 1;
    setConnStatus(
      "pending",
      `Attaching ${payload.length} file${payload.length > 1 ? "s" : ""}…`,
    );
    state.guestWorker.postMessage(
      {
        type: "stage-files",
        bootGen: state.guestBootGen,
        reqId: attachReqSeq,
        files: payload,
      },
      transfers,
    );
  }

  if (els.attachFileBtn && els.attachFileInput) {
    els.attachFileBtn.addEventListener("click", () => {
      if (!state.guestShellActive) return;
      els.attachFileInput.value = "";
      els.attachFileInput.click();
    });
    els.attachFileInput.addEventListener("change", () => {
      const files = els.attachFileInput.files;
      if (files && files.length > 0) {
        void stageAndPasteFiles(files);
      }
      els.attachFileInput.value = "";
    });
  }

  document.addEventListener("paste", (ev) => {
    if (els.shellView.hidden) return;
    if (!state.guestShellActive) return;
    const cd = ev.clipboardData || window.clipboardData;
    const pastedFiles = [];
    if (cd?.files && cd.files.length > 0) {
      pastedFiles.push(...Array.from(cd.files));
    } else if (cd?.items) {
      for (const item of Array.from(cd.items)) {
        if (item.kind === "file") {
          const f = item.getAsFile();
          if (f) pastedFiles.push(f);
        }
      }
    }
    if (pastedFiles.length > 0) {
      ev.preventDefault();
      void stageAndPasteFiles(pastedFiles);
      resetInputBuffer();
      return;
    }
    const text = cd?.getData?.("text");
    if (text) {
      ev.preventDefault();
      const payload = state.vt?.bracketedPaste
        ? `\x1b[200~${text.replace(/\x1b\[201~/g, "")}\x1b[201~`
        : text;
      sendShellInput(payload, { predict: false });
      resetInputBuffer();
    }
  });

  if (els.shellView) {
    let dragDepth = 0;
    const hasFiles = (ev) =>
      Array.from(ev.dataTransfer?.types || []).includes("Files");
    els.shellView.addEventListener("dragenter", (ev) => {
      if (els.shellView.hidden || !state.guestShellActive || !hasFiles(ev)) {
        return;
      }
      ev.preventDefault();
      dragDepth += 1;
      els.shellView.classList.add("drop-active");
    });
    els.shellView.addEventListener("dragover", (ev) => {
      if (els.shellView.hidden || !state.guestShellActive || !hasFiles(ev)) {
        return;
      }
      ev.preventDefault();
      if (ev.dataTransfer) ev.dataTransfer.dropEffect = "copy";
    });
    els.shellView.addEventListener("dragleave", (ev) => {
      if (!els.shellView.classList.contains("drop-active")) return;
      ev.preventDefault();
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) els.shellView.classList.remove("drop-active");
    });
    els.shellView.addEventListener("drop", (ev) => {
      dragDepth = 0;
      els.shellView.classList.remove("drop-active");
      if (els.shellView.hidden || !state.guestShellActive) return;
      const files = ev.dataTransfer?.files;
      if (files && files.length > 0) {
        ev.preventDefault();
        void stageAndPasteFiles(files);
      }
    });
  }

  let touchStartPos = null;
  els.shellView.addEventListener(
    "touchstart",
    (ev) => {
      if (ev.target?.closest?.("#mobileKeysBar")) {
        touchStartPos = null;
        return;
      }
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

  function notifyWorkerNetworkHint(kind) {
    if (state.guestWorker) {
      try {
        state.guestWorker.postMessage({ type: "net-hint", kind });
      } catch (_) {}
    }
  }

  window.addEventListener("online", () => notifyWorkerNetworkHint("online"));
  window.addEventListener("offline", () => notifyWorkerNetworkHint("offline"));
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) notifyWorkerNetworkHint("visible");
  });
  if (navigator.connection?.addEventListener) {
    navigator.connection.addEventListener("change", () =>
      notifyWorkerNetworkHint("connection-change"),
    );
  }

  window.addEventListener("pagehide", () => {
    closeKnockWaiting();
    closeGuestVm(false);
    sendKnockDisconnectBeacon();
  });

  if (document.fonts?.ready) {
    document.fonts.ready.then(() => {
      state.glyphMetrics = null;
      sendShellResize();
    });
  }

  async function loadVersionBadge() {
    try {
      const resp = await fetch("/tabnet/version.json", { cache: "no-store" });
      if (!resp.ok) return;
      const meta = await resp.json();
      if (!meta || typeof meta !== "object") return;
      const version = meta.version || "0.1.0";
      const rawRev = meta.gitShortRev || "unknown";
      const rev =
        meta.gitDirty && !String(rawRev).endsWith("-dirty")
          ? `${rawRev}-dirty`
          : String(rawRev);
      const label = `v${version} · ${rev}`;
      const details = [`vakhta web v${version}`, `commit: ${rev}`];
      if (meta.gitFullRev && meta.gitFullRev !== "unknown") {
        details.push(`sha: ${meta.gitFullRev}`);
      }
      if (meta.commitTimestampUtc) {
        details.push(`built: ${meta.commitTimestampUtc}`);
      }
      if (meta.ompVersion) {
        details.push(`omp: v${meta.ompVersion}`);
      }
      const tooltip = details.join("\n");
      for (const el of [els.hudVersion, els.onboardVersion]) {
        if (!el) continue;
        el.textContent = label;
        el.title = tooltip;
        el.hidden = false;
      }
    } catch (_) {}
  }

  async function boot() {
    loadVersionBadge();
    try {
      ensureGuestWorker();
    } catch (_) {}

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
