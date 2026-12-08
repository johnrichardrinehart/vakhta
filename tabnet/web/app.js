(() => {
  "use strict";

  const state = {
    ticket: null,
    ticketInfo: null,
    wasmApi: null,
    relayHandle: null,
    eventSource: null,
    sessions: [],
    runners: [],
    activeSessionId: null,
    seenSeqs: new Set(),
    liveCards: new Map(),
    casCache: new Map(),
    ttlTimer: null,
    pollTimer: null,
  };

  const els = {
    connDot: document.getElementById("connDot"),
    wasmBadge: document.getElementById("wasmBadge"),
    hudBar: document.getElementById("hudBar"),
    hudPrincipal: document.getElementById("hudPrincipal"),
    hudRelay: document.getElementById("hudRelay"),
    hudTtl: document.getElementById("hudTtl"),
    disconnectBtn: document.getElementById("disconnectBtn"),

    onboardView: document.getElementById("onboardView"),
    onboardWasmStatus: document.getElementById("onboardWasmStatus"),
    onboardForm: document.getElementById("onboardForm"),
    spiffeIdInput: document.getElementById("spiffeIdInput"),
    inviteSecretInput: document.getElementById("inviteSecretInput"),
    scopeSessionInput: document.getElementById("scopeSessionInput"),
    ttlInput: document.getElementById("ttlInput"),
    onboardError: document.getElementById("onboardError"),

    monitorView: document.getElementById("monitorView"),
    refreshBtn: document.getElementById("refreshBtn"),
    sessionFilter: document.getElementById("sessionFilter"),
    sessionList: document.getElementById("sessionList"),
    runnerList: document.getElementById("runnerList"),

    activeSessionId: document.getElementById("activeSessionId"),
    activeSessionStatus: document.getElementById("activeSessionStatus"),
    activeSessionHost: document.getElementById("activeSessionHost"),
    activeSessionPinned: document.getElementById("activeSessionPinned"),
    activeSessionEpoch: document.getElementById("activeSessionEpoch"),
    activeSessionMeta: document.getElementById("activeSessionMeta"),
    autoScrollToggle: document.getElementById("autoScrollToggle"),
    stepupToggleBtn: document.getElementById("stepupToggleBtn"),
    stepupDrawer: document.getElementById("stepupDrawer"),
    stepupAction: document.getElementById("stepupAction"),
    requestStepupBtn: document.getElementById("requestStepupBtn"),
    stepupOutput: document.getElementById("stepupOutput"),
    streamLog: document.getElementById("streamLog"),

    footerWsState: document.getElementById("footerWsState"),
    footerQuota: document.getElementById("footerQuota"),
    footerSseState: document.getElementById("footerSseState"),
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

  function formatBytes(n) {
    if (!Number.isFinite(n) || n <= 0) return "0 B";
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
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
      els.onboardWasmStatus.textContent =
        "Go WASM runtime unavailable; using JS relay fallback.";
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
      els.onboardWasmStatus.textContent = `Loaded Go WebAssembly transport (${api.version}) for blind /ws/udp framing.`;
      return api;
    } catch (err) {
      els.wasmBadge.textContent = "WASM fallback";
      els.onboardWasmStatus.textContent = `WASM unavailable (${err.message}); using native JS fallback.`;
      return null;
    }
  }

  function apiHeaders() {
    return { "x-vakhta-relay-ticket": state.ticket || "" };
  }

  async function fetchJson(path, init = {}) {
    const headers = Object.assign({}, apiHeaders(), init.headers || {});
    const resp = await fetch(path, Object.assign({}, init, { headers }));
    const text = await resp.text();
    let parsed = null;
    try {
      parsed = JSON.parse(text);
    } catch (_) {}
    if (!resp.ok) {
      const msg = (parsed && parsed.error) || text || `HTTP ${resp.status}`;
      throw new Error(msg);
    }
    return parsed;
  }

  async function fetchCasText(digest) {
    if (!digest) return null;
    if (state.casCache.has(digest)) return state.casCache.get(digest);
    try {
      const resp = await fetch(`/v1/tabnet/cas/${encodeURIComponent(digest)}`, {
        headers: apiHeaders(),
      });
      if (!resp.ok) return null;
      const text = await resp.text();
      state.casCache.set(digest, text);
      return text;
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
        onStatus: (st, detail) => {
          els.hudRelay.textContent = `relay: ${st}`;
          els.footerWsState.textContent = detail ? `${st} (${detail})` : st;
          if (st === "connected") els.connDot.className = "brand-dot live";
          else if (st === "error") els.connDot.className = "brand-dot err";
        },
        onMetrics: (m) => {
          const total = (m.txBytes || 0) + (m.rxBytes || 0);
          els.footerQuota.textContent = `${formatBytes(total)} / ${formatBytes(m.maxBytes || maxBytes)} (tx ${m.txPackets || 0}, rx ${m.rxPackets || 0})`;
        },
        onFrame: () => {},
      });
    } else {
      const ws = new WebSocket(wsUrl);
      ws.binaryType = "arraybuffer";
      ws.addEventListener("open", () => {
        els.hudRelay.textContent = "relay: connected (JS)";
        els.footerWsState.textContent = "connected (JS fallback)";
        els.connDot.className = "brand-dot live";
      });
      ws.addEventListener("close", (ev) => {
        els.hudRelay.textContent = `relay: closed (${ev.code})`;
        els.footerWsState.textContent = `closed (${ev.code})`;
      });
      state.relayHandle = { close: () => ws.close(1000, "tab closed") };
    }
  }

  function startTtlCountdown() {
    if (state.ttlTimer) clearInterval(state.ttlTimer);
    const update = () => {
      if (!state.ticketInfo || !state.ticketInfo.expires_at_ms) return;
      const rem = state.ticketInfo.expires_at_ms - Date.now();
      if (rem <= 0) {
        els.hudTtl.textContent = "expired";
        disconnectSession("Ephemeral monitoring ticket expired.");
        return;
      }
      els.hudTtl.textContent = `TTL ${formatDuration(rem)}`;
    };
    update();
    state.ttlTimer = setInterval(update, 1000);
  }

  function statusPillClass(status) {
    if (status === "active") return "pill pill-green";
    if (status === "pending" || status === "migrating")
      return "pill pill-yellow";
    if (status === "failed" || status === "terminated") return "pill pill-red";
    return "pill pill-muted";
  }

  function renderSessions() {
    const q = (els.sessionFilter.value || "").trim().toLowerCase();
    const filtered = state.sessions.filter((item) => {
      if (!q) return true;
      const s = item.session || {};
      const c = item.classification || {};
      return `${s.session_id || ""} ${s.host_id || ""} ${s.pinned_host_id || ""} ${c.group || ""} ${c.facet || ""} ${c.description || ""}`
        .toLowerCase()
        .includes(q);
    });

    if (filtered.length === 0) {
      els.sessionList.innerHTML =
        '<div class="muted small">No sessions match.</div>';
      return;
    }

    const groups = new Map();
    for (const item of filtered) {
      const c = item.classification || {};
      const key = `${c.group || "ungrouped"} / ${c.facet || "general"}`;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(item);
    }

    els.sessionList.innerHTML = "";
    for (const [groupName, items] of groups.entries()) {
      const title = document.createElement("div");
      title.className = "group-title";
      title.textContent = `${groupName} (${items.length})`;
      els.sessionList.appendChild(title);

      for (const item of items) {
        const s = item.session || {};
        const c = item.classification || {};
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = `session-item${s.session_id === state.activeSessionId ? " active" : ""}`;
        const host = s.host_id === "unassigned" ? "<pool>" : s.host_id || "?";
        const pinHtml = s.pinned_host_id
          ? `<span class="pill pill-accent">pinned</span>`
          : "";
        btn.innerHTML = `
          <div class="session-item-top">
            <strong>${escapeHtml(s.session_id || "?")}</strong>
            <span class="${statusPillClass(s.status)}">${escapeHtml(s.status || "?")}</span>
          </div>
          <div class="session-item-meta">
            <span>${escapeHtml(host)}</span>
            <span>e${Number(s.epoch || 0)}</span>
            ${pinHtml}
          </div>
          ${c.description ? `<div class="session-item-desc">${escapeHtml(c.description)}</div>` : ""}
        `;
        btn.addEventListener("click", () => selectSession(s.session_id));
        els.sessionList.appendChild(btn);
      }
    }
  }

  function renderRunners() {
    if (!state.runners.length) {
      els.runnerList.innerHTML =
        '<div class="muted small">No runners registered.</div>';
      return;
    }
    els.runnerList.innerHTML = "";
    for (const r of state.runners) {
      const row = document.createElement("div");
      row.className = "runner-row";
      const dot = r.alive
        ? '<span style="color:var(--green)">●</span>'
        : '<span style="color:var(--red)">○</span>';
      const count = (r.active_sessions || []).length;
      row.innerHTML = `
        <span>${dot} ${escapeHtml(r.host_id || "?")}</span>
        <span class="muted">${count} sess</span>
      `;
      els.runnerList.appendChild(row);
    }
  }

  async function refreshSidebar() {
    try {
      const [sessions, runners] = await Promise.all([
        fetchJson("/v1/tabnet/sessions"),
        fetchJson("/v1/tabnet/runners").catch(() => []),
      ]);
      state.sessions = Array.isArray(sessions) ? sessions : [];
      state.runners = Array.isArray(runners) ? runners : [];
      renderSessions();
      renderRunners();

      if (state.activeSessionId) {
        const current = state.sessions.find(
          (x) => x.session && x.session.session_id === state.activeSessionId,
        );
        if (current) updateSessionHeader(current);
      } else if (state.sessions.length > 0) {
        const preferred =
          (state.ticketInfo && state.ticketInfo.scoped_session_id) ||
          new URLSearchParams(location.search).get("session") ||
          state.sessions[0].session.session_id;
        const found = state.sessions.find(
          (x) => x.session && x.session.session_id === preferred,
        );
        selectSession(
          found
            ? found.session.session_id
            : state.sessions[0].session.session_id,
        );
      }
    } catch (err) {
      els.footerSseState.textContent = `refresh error: ${err.message}`;
    }
  }

  function updateSessionHeader(item) {
    const s = item.session || {};
    const c = item.classification || {};
    els.activeSessionId.textContent = s.session_id || "?";
    els.activeSessionStatus.hidden = false;
    els.activeSessionStatus.className = statusPillClass(s.status);
    els.activeSessionStatus.textContent = s.status || "?";

    els.activeSessionHost.hidden = false;
    els.activeSessionHost.textContent =
      s.host_id === "unassigned" ? "<pool>" : s.host_id || "?";

    if (s.pinned_host_id) {
      els.activeSessionPinned.hidden = false;
      els.activeSessionPinned.textContent =
        s.pinned_host_id === s.host_id
          ? "pinned"
          : `pinned:${s.pinned_host_id}`;
    } else {
      els.activeSessionPinned.hidden = true;
    }

    els.activeSessionEpoch.hidden = false;
    els.activeSessionEpoch.textContent = `epoch ${s.epoch || 0}`;

    const owner = s.owner_spiffe_id
      ? `owner: ${s.owner_spiffe_id}`
      : "local owner";
    els.activeSessionMeta.textContent = `${c.group || "ungrouped"} / ${c.facet || "general"} · ${owner}`;
  }

  function scrollLogIfAuto() {
    if (els.autoScrollToggle.checked) {
      els.streamLog.scrollTop = els.streamLog.scrollHeight;
    }
  }

  function getOrCreateLiveCard(chunk) {
    const reqId = chunk.request_id || "active";
    const existing = state.liveCards.get(reqId);
    if (existing) {
      return existing;
    }

    if (els.streamLog.querySelector(".empty-state")) {
      els.streamLog.innerHTML = "";
    }

    const card = document.createElement("article");
    card.className = "delta-card delta-card--live";

    const payload = chunk.payload || {};
    const metaParts = [];
    if (payload.host_id) metaParts.push(payload.host_id);
    if (payload.model) metaParts.push(payload.model);

    const header = document.createElement("div");
    header.className = "delta-card-header";
    const left = document.createElement("div");
    const statusPill = document.createElement("span");
    statusPill.className = "pill pill-live";
    statusPill.textContent = "LIVE";
    const labelSpan = document.createElement("span");
    labelSpan.className = "muted";
    labelSpan.textContent = metaParts.length
      ? ` ${metaParts.join(" · ")} · streaming…`
      : " streaming…";
    left.appendChild(statusPill);
    left.appendChild(labelSpan);

    const right = document.createElement("div");
    right.className = "muted";
    right.textContent = new Date(
      chunk.timestamp_ms || Date.now(),
    ).toLocaleTimeString();

    header.appendChild(left);
    header.appendChild(right);

    const thinkingWrap = document.createElement("details");
    thinkingWrap.className = "thinking-box";
    thinkingWrap.hidden = true;
    const thinkingSummary = document.createElement("summary");
    thinkingSummary.textContent = "thinking";
    const thinkingEl = document.createElement("pre");
    thinkingEl.className = "thinking-body";
    thinkingWrap.appendChild(thinkingSummary);
    thinkingWrap.appendChild(thinkingEl);

    const toolPrepEl = document.createElement("div");
    toolPrepEl.className = "tool-prep-banner";
    toolPrepEl.hidden = true;

    const textEl = document.createElement("pre");
    textEl.className = "delta-body";
    textEl.hidden = true;

    card.appendChild(header);
    card.appendChild(thinkingWrap);
    card.appendChild(toolPrepEl);
    card.appendChild(textEl);
    els.streamLog.appendChild(card);

    const entry = {
      card,
      statusPill,
      labelSpan,
      thinkingWrap,
      thinkingEl,
      toolPrepEl,
      textEl,
      hasContent: false,
      toolArgsLen: 0,
    };
    state.liveCards.set(reqId, entry);
    scrollLogIfAuto();
    return entry;
  }

  function handleStreamChunk(chunk) {
    if (!chunk || !chunk.kind) return;
    const entry = getOrCreateLiveCard(chunk);

    if (chunk.kind === "turn_start") {
      els.streamLog.appendChild(entry.card);
      scrollLogIfAuto();
      return;
    }

    if (chunk.kind === "thinking_delta" && chunk.text) {
      entry.thinkingWrap.hidden = false;
      entry.thinkingEl.textContent += chunk.text;
      entry.hasContent = true;
      els.streamLog.appendChild(entry.card);
      scrollLogIfAuto();
      return;
    }

    if (chunk.kind === "assistant_text_delta" && chunk.text) {
      entry.textEl.hidden = false;
      entry.textEl.textContent += chunk.text;
      entry.hasContent = true;
      els.streamLog.appendChild(entry.card);
      scrollLogIfAuto();
      return;
    }

    if (chunk.kind === "tool_call_delta" && chunk.text) {
      entry.toolArgsLen += chunk.text.length;
      entry.toolPrepEl.hidden = false;
      entry.toolPrepEl.textContent = `Preparing tool call… (${entry.toolArgsLen} chars)`;
      els.streamLog.appendChild(entry.card);
      scrollLogIfAuto();
      return;
    }

    if (chunk.kind === "tool_output_delta" && chunk.text) {
      entry.textEl.hidden = false;
      entry.textEl.textContent += chunk.text;
      entry.hasContent = true;
      els.streamLog.appendChild(entry.card);
      scrollLogIfAuto();
      return;
    }

    if (chunk.kind === "turn_end") {
      entry.card.classList.remove("delta-card--live");
      entry.statusPill.className = "pill pill-muted";
      entry.statusPill.textContent = "DONE";
      entry.toolPrepEl.hidden = true;
      entry.labelSpan.textContent = entry.labelSpan.textContent.replace(
        "streaming…",
        "turn complete",
      );
      scrollLogIfAuto();
    }
  }

  async function appendDeltaCard(delta) {
    if (!delta || state.seenSeqs.has(delta.seq)) return;
    state.seenSeqs.add(delta.seq);

    const payload = delta.payload || {};
    const reqId = payload.request_id || "";
    if (reqId && state.liveCards.has(reqId)) {
      const live = state.liveCards.get(reqId);
      if (delta.kind === "tool_call" || delta.kind === "tool_result") {
        live.toolPrepEl.hidden = true;
        live.toolArgsLen = 0;
      } else if (delta.kind === "turn_digest") {
        live.card.classList.remove("delta-card--live");
        live.statusPill.className = "pill pill-cyan";
        live.statusPill.textContent = `#${delta.seq} turn_digest`;
        live.labelSpan.textContent = ` epoch ${delta.epoch}`;
        live.toolPrepEl.hidden = true;
        if (!live.hasContent && delta.cas_digest) {
          const fullText = await fetchCasText(delta.cas_digest);
          if (fullText !== null) {
            live.textEl.hidden = false;
            live.textEl.textContent = fullText
              .replace(/^\r?\n+/, "")
              .replace(/\r?\n+$/, "");
          }
        }
        state.liveCards.delete(reqId);
        scrollLogIfAuto();
        return;
      }
    }

    if (els.streamLog.querySelector(".empty-state")) {
      els.streamLog.innerHTML = "";
    }

    const card = document.createElement("article");
    let extraClass = "";
    let pillClass = "pill pill-cyan";
    if (delta.kind === "tool_call") {
      extraClass = " delta-card--tool-call";
      pillClass = "pill pill-amber";
    } else if (delta.kind === "tool_result") {
      extraClass = payload.is_error
        ? " delta-card--tool-error"
        : " delta-card--tool-result";
      pillClass = payload.is_error ? "pill pill-danger" : "pill pill-green";
    }
    card.className = `delta-card${extraClass}`;

    const metaParts = [];
    if (payload.host_id) metaParts.push(payload.host_id);
    if (payload.model) metaParts.push(payload.model);
    if (payload.tool) metaParts.push(payload.tool);
    if (delta.timestamp_ms) {
      metaParts.push(new Date(delta.timestamp_ms).toLocaleTimeString());
    }

    const header = document.createElement("div");
    header.className = "delta-card-header";
    header.innerHTML = `
      <div>
        <strong>#${delta.seq}</strong>
        <span class="${pillClass}">${escapeHtml(delta.kind || "delta")}</span>
        <span class="muted">epoch ${delta.epoch}</span>
      </div>
      <div class="muted">${escapeHtml(metaParts.join(" · "))}</div>
    `;

    const body = document.createElement("pre");
    body.className = "delta-body";
    body.textContent = delta.cas_digest
      ? `${delta.summary || ""}\n(loading full CAS output…)`
      : delta.summary || "";

    card.appendChild(header);
    card.appendChild(body);
    els.streamLog.appendChild(card);

    if (reqId && state.liveCards.has(reqId)) {
      const live = state.liveCards.get(reqId);
      if (live.card.parentNode === els.streamLog) {
        els.streamLog.appendChild(live.card);
      }
    }

    scrollLogIfAuto();

    if (delta.cas_digest) {
      const fullText = await fetchCasText(delta.cas_digest);
      if (fullText !== null) {
        body.textContent = fullText
          .replace(/^\r?\n+/, "")
          .replace(/\r?\n+$/, "");
        scrollLogIfAuto();
      }
    }
  }

  function closeEventSource() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
  }

  async function selectSession(sessionId) {
    if (!sessionId) return;
    state.activeSessionId = sessionId;
    state.seenSeqs.clear();
    state.liveCards.clear();
    els.streamLog.innerHTML =
      '<div class="empty-state">Loading session transcript…</div>';
    renderSessions();
    closeEventSource();

    try {
      const detail = await fetchJson(
        `/v1/tabnet/sessions/${encodeURIComponent(sessionId)}`,
      );
      updateSessionHeader(detail);
      const deltas = (detail.session && detail.session.deltas) || [];
      let lastSeq = 0;
      if (deltas.length === 0) {
        els.streamLog.innerHTML =
          '<div class="empty-state">No turn deltas recorded yet. Waiting for live events…</div>';
      } else {
        for (const d of deltas) {
          lastSeq = Math.max(lastSeq, Number(d.seq || 0));
          await appendDeltaCard(d);
        }
      }

      const sseUrl = `/v1/tabnet/sessions/${encodeURIComponent(sessionId)}/events?since_seq=${lastSeq}&ticket=${encodeURIComponent(state.ticket)}`;
      const es = new EventSource(sseUrl);
      state.eventSource = es;
      els.footerSseState.textContent = `streaming ${sessionId} (since seq ${lastSeq})`;

      es.addEventListener("semantic_delta", (ev) => {
        try {
          const delta = JSON.parse(ev.data);
          appendDeltaCard(delta);
        } catch (_) {}
      });
      es.addEventListener("stream_chunk", (ev) => {
        try {
          const chunk = JSON.parse(ev.data);
          handleStreamChunk(chunk);
        } catch (_) {}
      });
      es.addEventListener("open", () => {
        els.footerSseState.textContent = `live SSE (${sessionId})`;
      });
      es.addEventListener("error", () => {
        els.footerSseState.textContent = `SSE reconnecting (${sessionId})…`;
      });
    } catch (err) {
      els.streamLog.innerHTML = `<div class="error-banner">Failed to load session: ${escapeHtml(err.message)}</div>`;
      els.footerSseState.textContent = `error: ${err.message}`;
    }
  }

  function enterMonitor(rawTicket, preferredSessionId) {
    state.ticket = rawTicket;
    state.ticketInfo = parseTicketPayload(rawTicket);
    if (!state.ticketInfo) {
      showOnboardError("Malformed relay ticket.");
      return;
    }
    if (
      state.ticketInfo.expires_at_ms &&
      Date.now() >= state.ticketInfo.expires_at_ms
    ) {
      showOnboardError(
        "Relay ticket has expired. Request a new ephemeral link.",
      );
      return;
    }

    els.onboardView.hidden = true;
    els.monitorView.hidden = false;
    els.hudBar.hidden = false;
    els.hudPrincipal.textContent = formatSpiffe(
      state.ticketInfo.guest_spiffe_id,
    );

    if (preferredSessionId) {
      state.activeSessionId = null;
    }

    connectBlindRelay();
    startTtlCountdown();
    refreshSidebar().then(() => {
      if (preferredSessionId && state.activeSessionId !== preferredSessionId) {
        selectSession(preferredSessionId);
      }
    });

    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = setInterval(refreshSidebar, 10000);
  }

  function disconnectSession(reasonText) {
    closeEventSource();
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
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }

    state.ticket = null;
    state.ticketInfo = null;
    state.activeSessionId = null;
    state.sessions = [];
    state.casCache.clear();
    state.seenSeqs.clear();

    els.monitorView.hidden = true;
    els.hudBar.hidden = true;
    els.onboardView.hidden = false;
    els.connDot.className = "brand-dot";
    if (reasonText) showOnboardError(reasonText);
  }

  function showOnboardError(msg) {
    els.onboardError.hidden = false;
    els.onboardError.textContent = msg;
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  els.onboardForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    els.onboardError.hidden = true;
    const guest_spiffe_id = els.spiffeIdInput.value.trim();
    const invite_secret = els.inviteSecretInput.value;
    const scoped_session_id = els.scopeSessionInput.value.trim() || null;
    const ttl_secs = Number(els.ttlInput.value || 600);

    try {
      const resp = await fetch("/v1/guest/onboard", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          guest_spiffe_id,
          invite_secret,
          ttl_secs,
          scoped_session_id,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        showOnboardError(data.error || `HTTP ${resp.status}`);
        return;
      }
      els.inviteSecretInput.value = "";
      enterMonitor(data.ticket, scoped_session_id);
    } catch (err) {
      showOnboardError(`Onboarding failed: ${err.message}`);
    }
  });

  els.disconnectBtn.addEventListener("click", () =>
    disconnectSession("Disconnected and wiped ephemeral tab state."),
  );
  els.refreshBtn.addEventListener("click", () => refreshSidebar());
  els.sessionFilter.addEventListener("input", () => renderSessions());

  els.stepupToggleBtn.addEventListener("click", () => {
    els.stepupDrawer.hidden = !els.stepupDrawer.hidden;
  });

  els.requestStepupBtn.addEventListener("click", async () => {
    if (!state.activeSessionId) return;
    els.stepupOutput.hidden = false;
    els.stepupOutput.textContent = "Creating step-up challenge…";
    try {
      const action = els.stepupAction.value;
      const resp = await fetchJson("/v1/tabnet/stepup/challenge", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          action,
          resource: state.activeSessionId,
          justification: "tabnet browser guest elevation request",
        }),
      });
      els.stepupOutput.textContent =
        `Challenge ID: ${resp.challenge_id}\n` +
        `Approve from an owned device:\n` +
        `  vakhta stepup verify ${resp.challenge_id} --approver-spiffe-id spiffe://vakhta.internal/human/john --method fido2`;
    } catch (err) {
      els.stepupOutput.textContent = `Step-up challenge failed: ${err.message}`;
    }
  });

  // Always disconnect ephemeral peer cleanly when the browser tab closes.
  window.addEventListener("pagehide", () => {
    closeEventSource();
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

    // Check for one-click ephemeral watch URL fragment: #ticket=<signed>
    const querySession = new URLSearchParams(location.search).get("session");
    if (querySession) {
      els.scopeSessionInput.value = querySession;
    }
    const hashParams = new URLSearchParams(location.hash.replace(/^#/, ""));
    const hashTicket = hashParams.get("ticket");
    if (hashTicket) {
      // Strip ticket from browser URL immediately so it never leaks via Referer/history.
      const cleanUrl = location.pathname + location.search;
      history.replaceState(null, "", cleanUrl);
      enterMonitor(hashTicket, querySession);
    }
  }

  boot();
})();
