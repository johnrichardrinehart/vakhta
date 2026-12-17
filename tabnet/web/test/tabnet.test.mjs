import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  HEARTBEAT_FRAME,
  createVakhtaRelayNetBackend,
  decodeUdpFrame,
  encodeUdpFrame,
} from "../relay-net.js";
import vt100Mod from "../vt100.js";

const VT100Terminal = vt100Mod?.VT100Terminal ?? globalThis.VT100Terminal;

// ---- Minimal DOM mock for testing VT100Terminal in pure Node ----

class MockNode {
  constructor(ownerDocument) {
    this.ownerDocument = ownerDocument;
    this.parentNode = null;
    this.childNodes = [];
  }

  get firstChild() {
    return this.childNodes[0] ?? null;
  }

  appendChild(child) {
    if (child.nodeType === 11) {
      // DocumentFragment: move all children
      const kids = child.childNodes.slice();
      child.childNodes.length = 0;
      for (const k of kids) {
        this.appendChild(k);
      }
      return child;
    }
    if (child.parentNode) {
      child.parentNode.removeChild(child);
    }
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }

  removeChild(child) {
    const idx = this.childNodes.indexOf(child);
    if (idx !== -1) {
      this.childNodes.splice(idx, 1);
      child.parentNode = null;
    }
    return child;
  }

  replaceChildren(...nodes) {
    for (const c of this.childNodes) {
      c.parentNode = null;
    }
    this.childNodes.length = 0;
    for (const n of nodes) {
      if (typeof n === "string") {
        this.appendChild(this.ownerDocument.createTextNode(n));
      } else if (n) {
        this.appendChild(n);
      }
    }
  }
}

class MockTextNode extends MockNode {
  constructor(ownerDocument, text) {
    super(ownerDocument);
    this.nodeType = 3;
    this._text = String(text);
  }

  get textContent() {
    return this._text;
  }

  set textContent(v) {
    this._text = String(v);
  }
}

class MockDocumentFragment extends MockNode {
  constructor(ownerDocument) {
    super(ownerDocument);
    this.nodeType = 11;
  }
}

class MockElement extends MockNode {
  constructor(ownerDocument, tagName) {
    super(ownerDocument);
    this.nodeType = 1;
    this.tagName = tagName.toUpperCase();
    this.className = "";
    this.hidden = false;
    this.style = {};
    this.scrollTop = 0;
    this.clientHeight = 300;
    this._explicitScrollHeight = null;
  }

  get children() {
    return this.childNodes.filter((n) => n.nodeType === 1);
  }

  get scrollHeight() {
    if (this._explicitScrollHeight !== null) return this._explicitScrollHeight;
    // Count visible .vt-row descendants (18px each)
    const countRows = (node) => {
      if (node.hidden || node.style?.display === "none") return 0;
      let total = node.className === "vt-row" ? 1 : 0;
      for (const c of node.childNodes) {
        if (c.nodeType === 1) total += countRows(c);
      }
      return total;
    };
    return countRows(this) * 18;
  }

  get textContent() {
    return this.childNodes.map((c) => c.textContent).join("");
  }

  set textContent(v) {
    for (const c of this.childNodes) c.parentNode = null;
    this.childNodes.length = 0;
    const str = String(v);
    if (str.length > 0) {
      this.appendChild(this.ownerDocument.createTextNode(str));
    }
  }
}

function createMockDocument() {
  const doc = {
    createElement(tag) {
      return new MockElement(doc, tag);
    },
    createTextNode(text) {
      return new MockTextNode(doc, text);
    },
    createDocumentFragment() {
      return new MockDocumentFragment(doc);
    },
  };
  return doc;
}

function createTerminalEnv(cols = 40, rows = 10) {
  const doc = createMockDocument();
  const container = doc.createElement("div");
  const pendingRafs = [];
  let nextRafId = 1;
  const raf = (cb) => {
    const id = nextRafId++;
    pendingRafs.push({ id, cb });
    return id;
  };
  const flushRaf = () => {
    const batch = pendingRafs.splice(0, pendingRafs.length);
    for (const item of batch) item.cb();
  };
  globalThis.document = doc;
  globalThis.requestAnimationFrame = raf;
  const vt = new VT100Terminal(container, cols, rows);
  return { doc, container, vt, pendingRafs, flushRaf };
}

function rowText(vt, r) {
  return vt.grid[r]
    .map((c) => c.ch)
    .join("")
    .trimEnd();
}

function activeRowDivs(container) {
  const viewportEl = container.children.find(
    (c) => c.className === "vt-viewport",
  );
  if (viewportEl) return viewportEl.children;
  return container.children;
}

function scrollbackRowDivs(container) {
  const sbEl = container.children.find((c) => c.className === "vt-scrollback");
  return sbEl ? sbEl.children : [];
}

// ---- Mock WebSocket for relay-net.js ----

function createMockWebSocketClass() {
  const instances = [];

  class MockWebSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;

    constructor(url) {
      this.url = url;
      this.binaryType = "blob";
      this.readyState = MockWebSocket.CONNECTING;
      this.sent = [];
      this.sendHook = null;
      this.closeCalls = [];
      this._listeners = new Map();
      instances.push(this);
    }

    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, []);
      this._listeners.get(type).push(fn);
    }

    emit(type, ev = {}) {
      for (const fn of this._listeners.get(type) ?? []) {
        fn(ev);
      }
    }

    open() {
      this.readyState = MockWebSocket.OPEN;
      this.emit("open", {});
    }

    receiveBinary(uint8) {
      const buf = uint8.buffer.slice(
        uint8.byteOffset,
        uint8.byteOffset + uint8.byteLength,
      );
      this.emit("message", { data: buf });
    }

    send(data) {
      if (this.sendHook) this.sendHook(data);
      this.sent.push(new Uint8Array(data));
    }

    close(code = 1000, reason = "") {
      this.closeCalls.push({ code, reason });
      if (this.readyState === MockWebSocket.CLOSED) return;
      this.readyState = MockWebSocket.CLOSED;
      this.emit("close", { code, reason });
    }
  }

  return { MockWebSocket, instances };
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

// ---- VT100Terminal tests ----

describe("vt100.js", () => {
  it("parses SGR 16/256/truecolor styling, attributes, and reset", () => {
    const { container, vt } = createTerminalEnv(40, 6);
    vt.write(
      "\x1b[1;3;4;31;44mA\x1b[0m" +
        "\x1b[38;5;196;48;5;235mB\x1b[0m" +
        "\x1b[38;2;12;34;56;48;2;78;90;123;2;7mC\x1b[22;27;39;49mD",
    );
    vt.renderNow();

    const cellA = vt.grid[0][0];
    assert.equal(cellA.ch, "A");
    assert.equal(cellA.style.bold, true);
    assert.equal(cellA.style.italic, true);
    assert.equal(cellA.style.underline, true);
    assert.equal(cellA.style.fg, "#f38ba8");
    assert.equal(cellA.style.bg, "#89b4fa");

    const cellB = vt.grid[0][1];
    assert.equal(cellB.ch, "B");
    assert.equal(cellB.style.bold, false);
    assert.equal(cellB.style.fg, "rgb(255,0,0)");
    assert.equal(cellB.style.bg, "rgb(38,38,38)");

    const cellC = vt.grid[0][2];
    assert.equal(cellC.ch, "C");
    assert.equal(cellC.style.fg, "rgb(12,34,56)");
    assert.equal(cellC.style.bg, "rgb(78,90,123)");
    assert.equal(cellC.style.dim, true);
    assert.equal(cellC.style.inverse, true);

    const cellD = vt.grid[0][3];
    assert.equal(cellD.ch, "D");
    assert.equal(cellD.style.fg, "");
    assert.equal(cellD.style.bg, "");
    assert.equal(cellD.style.dim, false);
    assert.equal(cellD.style.inverse, false);

    // Interned styles share object identity for identical styles
    vt.write("E");
    assert.strictEqual(vt.grid[0][3].style, vt.grid[0][4].style);

    const rows = activeRowDivs(container);
    const spans = rows[0].children;
    assert.equal(spans[0].textContent, "A");
    assert.equal(spans[0].style.fontWeight, "700");
    assert.equal(spans[0].style.fontStyle, "italic");
    assert.equal(spans[0].style.textDecoration, "underline");
    assert.equal(spans[1].textContent, "B");
    assert.equal(spans[1].style.color, "rgb(255,0,0)");
    assert.equal(spans[2].textContent, "C");
    // Inverse swaps fg and bg
    assert.equal(spans[2].style.color, "rgb(78,90,123)");
    assert.equal(spans[2].style.backgroundColor, "rgb(12,34,56)");
  });

  it("saves and restores screen, cursor, and style across alternate screen (?1049h / ?1049l)", () => {
    const { container, vt } = createTerminalEnv(30, 6);
    vt.write("main line 1\r\n\x1b[32mgreen");
    const savedCx = vt.cx;
    const savedCy = vt.cy;
    vt.renderNow();

    vt.write("\x1b[?1049hALT SCREEN");
    assert.equal(vt.inAltScreen, true);
    assert.equal(rowText(vt, 0), "ALT SCREEN");
    assert.equal(rowText(vt, 1), "");
    vt.renderNow();
    const sbEl = container.children.find(
      (c) => c.className === "vt-scrollback",
    );
    if (sbEl) assert.equal(sbEl.hidden, true);

    vt.write("\x1b[?1049l!");
    assert.equal(vt.inAltScreen, false);
    assert.equal(vt.cy, savedCy);
    assert.equal(vt.cx, savedCx + 1);
    assert.equal(rowText(vt, 0), "main line 1");
    assert.equal(rowText(vt, 1), "green!");
    assert.equal(vt.grid[1][savedCx].style.fg, "#a6e3a1");
  });

  it("buffers rendering during synchronized output (?2026h / ?2026l)", () => {
    const { vt, pendingRafs, flushRaf } = createTerminalEnv(30, 6);
    vt.write("\x1b[?2026hframe-part-1");
    assert.equal(vt.syncDepth, 1);
    assert.equal(
      pendingRafs.length,
      0,
      "must not schedule render during ?2026h",
    );

    vt.write("-part-2");
    assert.equal(pendingRafs.length, 0);

    vt.write("\x1b[?2026l");
    assert.equal(vt.syncDepth, 0);
    assert.equal(pendingRafs.length, 1, "must schedule render on ?2026l");
    flushRaf();
    assert.equal(rowText(vt, 0), "frame-part-1-part-2");
  });

  it("handles clear sequences and CSI J/K/r/L/M/P/@", () => {
    const { container, vt } = createTerminalEnv(20, 6);

    // Populate scrollback and screen
    for (let i = 0; i < 8; i += 1) {
      vt.write(`L${i}\r\n`);
    }
    assert.ok(vt.scrollback.length > 0);
    vt.renderNow();

    // CSI 3 J clears screen and scrollback
    vt.write("\x1b[3J");
    assert.equal(vt.scrollback.length, 0);
    vt.renderNow();
    assert.equal(scrollbackRowDivs(container).length, 0);

    // CSI H + CSI J clears from cursor down
    vt.write("\x1b[1;1Hrow0\r\nrow1\r\nrow2");
    vt.write("\x1b[2;3H\x1b[J");
    assert.equal(rowText(vt, 0), "row0");
    assert.equal(rowText(vt, 1), "ro");
    assert.equal(rowText(vt, 2), "");

    // CSI K (0, 1, 2)
    vt.write("\x1b[1;1Habcdef\x1b[1;4H\x1b[0K");
    assert.equal(rowText(vt, 0), "abc");
    vt.write("\x1b[1;1Habcdef\x1b[1;3H\x1b[1K");
    assert.equal(
      vt.grid[0]
        .slice(0, 6)
        .map((c) => c.ch)
        .join(""),
      "   def",
    );
    vt.write("\x1b[1;1Habcdef\x1b[2K");
    assert.equal(rowText(vt, 0), "");

    // CSI P (delete chars) and CSI @ (insert chars)
    vt.write("\x1b[1;1Habcdef\x1b[1;3H\x1b[2P");
    assert.equal(rowText(vt, 0), "abef");
    vt.write("\x1b[1;3H\x1b[2@XY");
    assert.equal(rowText(vt, 0), "abXYef");

    // CSI r (scroll region), L (insert line), M (delete line)
    vt.write("\x1bc"); // RIS full reset
    assert.equal(vt.cx, 0);
    assert.equal(vt.cy, 0);
    vt.write("r0\r\nr1\r\nr2\r\nr3\r\nr4\r\nr5");
    vt.write("\x1b[2;5r"); // rows 1..4 (0-indexed)
    vt.write("\x1b[3;1H\x1b[1L"); // insert blank line at row 2
    assert.equal(rowText(vt, 0), "r0");
    assert.equal(rowText(vt, 1), "r1");
    assert.equal(rowText(vt, 2), "");
    assert.equal(rowText(vt, 3), "r2");
    assert.equal(rowText(vt, 4), "r3");
    assert.equal(rowText(vt, 5), "r5");

    vt.write("\x1b[3;1H\x1b[1M"); // delete line at row 2
    assert.equal(rowText(vt, 2), "r2");
    assert.equal(rowText(vt, 3), "r3");
    assert.equal(rowText(vt, 4), "");
    assert.equal(rowText(vt, 5), "r5");
  });

  it("supports resize and enforces the 800-row scrollback cap", () => {
    const { container, vt } = createTerminalEnv(40, 8);
    for (let i = 0; i < 850; i += 1) {
      vt.write(`line-${i}\r\n`);
    }
    assert.equal(vt.scrollback.length, 800);
    vt.renderNow();
    assert.equal(scrollbackRowDivs(container).length, 800);
    assert.match(scrollbackRowDivs(container)[0].textContent, /line-43/);

    vt.resize(25, 6);
    assert.equal(vt.cols, 25);
    assert.equal(vt.rows, 6);
    vt.renderNow();
    assert.equal(activeRowDivs(container).length, 6);
  });

  it("renders incrementally without replacing untouched row nodes or slamming scrollTop when scrolled up", () => {
    const { container, vt } = createTerminalEnv(40, 8);
    vt.write("row0\r\nrow1\r\nrow2\r\nrow3");
    vt.renderNow();

    const rowsBefore = activeRowDivs(container).slice();
    assert.equal(rowsBefore.length, 8);
    const untouchedRow0 = rowsBefore[0];
    const untouchedRow1 = rowsBefore[1];
    const row0ChildBefore = untouchedRow0.firstChild;

    // Update only row 2 (move cursor to row 3 col 1 -> 0-indexed row 2)
    vt.write("\x1b[3;1HUPDATED");
    vt.renderNow();

    const rowsAfter = activeRowDivs(container);
    assert.strictEqual(
      rowsAfter[0],
      untouchedRow0,
      "row 0 div identity preserved",
    );
    assert.strictEqual(
      rowsAfter[1],
      untouchedRow1,
      "row 1 div identity preserved",
    );
    assert.strictEqual(
      rowsAfter[0].firstChild,
      row0ChildBefore,
      "untouched row 0 child text node was not recreated",
    );
    assert.match(rowsAfter[2].textContent, /UPDATED/);

    // Fill scrollback so container overflows clientHeight (300px)
    for (let i = 0; i < 40; i += 1) {
      vt.write(`scroll-${i}\r\n`);
    }
    vt.renderNow();
    assert.ok(container.scrollHeight > container.clientHeight);
    assert.equal(
      container.scrollTop,
      container.scrollHeight,
      "auto-scrolls when already at bottom",
    );

    // User scrolls up away from bottom
    container.scrollTop = 40;
    vt.write("new-line-while-scrolled-up\r\n");
    vt.renderNow();
    assert.equal(
      container.scrollTop,
      40,
      "must not slam scrollTop when user is scrolled up",
    );

    // User returns to bottom -> auto-scroll resumes
    container.scrollTop = container.scrollHeight - container.clientHeight;
    vt.write("new-line-at-bottom\r\n");
    vt.renderNow();
    assert.equal(container.scrollTop, container.scrollHeight);
  });

  it("flushes immediately after idle via flushImmediate and coalesces rapid bursts via rAF", () => {
    const { container, vt, pendingRafs, flushRaf } = createTerminalEnv(30, 6);
    let now = 1000;
    vt._nowMs = () => now;

    // First write after idle renders synchronously on flushImmediate()
    vt.write("A");
    assert.equal(vt.flushImmediate(12), true);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "A");
    assert.equal(pendingRafs.length, 1); // canceled rAF callback is a no-op if fired
    flushRaf();

    // Burst write within 12ms defers to rAF instead of synchronous paint
    now += 4;
    vt.write("B");
    assert.equal(vt.flushImmediate(12), false);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "A");
    assert.equal(pendingRafs.length, 1);
    flushRaf();
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "AB");

    // Write after >= 12ms idle flushes synchronously again
    now += 20;
    vt.write("C");
    assert.equal(vt.flushImmediate(12), true);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "ABC");

    // Synchronized output (?2026h) still suppresses flushImmediate
    now += 20;
    vt.write("\x1b[?2026hD");
    assert.equal(vt.flushImmediate(12), false);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "ABC");
    vt.write("\x1b[?2026l");
    assert.equal(vt.flushImmediate(12), true);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "ABCD");
  });

  it("predicts printable keys and backspaces after epoch confirmation and reconciles ANSI output", () => {
    const { container, vt } = createTerminalEnv(60, 8);
    vt.write("$ ");
    vt.renderNow();
    assert.equal(vt.cx, 2);

    // Epoch 1 starts tentative: first key is tracked but not shown until guest confirms
    assert.equal(vt.predictInput("a"), false);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "$");
    assert.equal(vt.grid[0][2].ch, " ");

    // Guest echoes 'a' with explicit fg color -> confirms epoch 1!
    vt.write("\x1b[?25l\x1b[38;5;254ma\x1b[39m\x1b[?25h");
    vt.flushImmediate(0);
    assert.equal(vt.pendingPredictionCount, 0);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "$ a");

    // Subsequent overlapping keys "bc" render immediately before guest responds
    assert.equal(vt.predictInput("b"), true);
    assert.equal(vt.predictInput("c"), true);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "$ abc");
    // Ground truth remains unmutated until guest confirms
    assert.equal(vt.grid[0][3].ch, " ");

    // Guest confirms 'b' (with fg color 254) while 'c' is still in flight;
    // 'c' inherits authoritative fg color from 'b' (rosh style propagation).
    vt.write(
      "\x1b[?25l\x1b[?7l\r$ \x1b[38;5;254mab\x1b[39m\x1b[0m\x1b[K\x1b[?7h\x1b[5G\x1b[?25h",
    );
    vt.flushImmediate(0);
    assert.ok(vt.pendingPredictionCount > 0);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "$ abc");
    assert.equal(vt._predCells[4].style.fg, "rgb(228,228,228)");

    // Guest confirms 'c'
    vt.write(
      "\x1b[?25l\x1b[?7l\r$ \x1b[38;5;254mabc\x1b[39m\x1b[0m\x1b[K\x1b[?7h\x1b[6G\x1b[?25h",
    );
    vt.flushImmediate(0);
    assert.equal(vt.pendingPredictionCount, 0);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "$ abc");

    // Predict Backspace (DEL 0x7f), then re-type 'd' before confirm
    assert.equal(vt.predictInput("\x7f"), true);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "$ ab");
    assert.equal(vt.predictInput("d"), true);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "$ abd");

    // Guest confirms intermediate Backspace (in origChars) without dropping 'd', then confirms 'd'
    vt.write(
      "\x1b[?25l\x1b[?7l\r$ \x1b[38;5;254mab\x1b[39m\x1b[0m\x1b[K\x1b[?7h\x1b[5G\x1b[?25h",
    );
    vt.flushImmediate(0);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "$ abd");

    vt.write(
      "\x1b[?25l\x1b[?7l\r$ \x1b[38;5;254mabd\x1b[39m\x1b[0m\x1b[K\x1b[?7h\x1b[6G\x1b[?25h",
    );
    vt.flushImmediate(0);
    assert.equal(vt.pendingPredictionCount, 0);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "$ abd");

    // Coalesced type + BS (0x08) + DEL (0x7f) + retype ("xy" -> "\x08\x7f" -> "z")
    assert.equal(vt.predictInput("x"), true);
    assert.equal(vt.predictInput("y"), true);
    assert.equal(vt.predictInput("\x08"), true);
    assert.equal(vt.predictInput("\x7f"), true);
    assert.equal(vt.predictInput("z"), true);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "$ abdz");
    // Guest emits coalesced "abd" then "abdz"
    vt.write("\x1b[?25l\r$ \x1b[38;5;254mabd\x1b[39m\x1b[K\x1b[6G\x1b[?25h");
    vt.flushImmediate(0);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "$ abdz");
    vt.write("\x1b[?25l\r$ \x1b[38;5;254mabdz\x1b[39m\x1b[K\x1b[7G\x1b[?25h");
    vt.flushImmediate(0);
    assert.equal(vt.pendingPredictionCount, 0);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "$ abdz");
  });

  it("predicts arrow movement and mid-line insert/delete shifting without corrupting borders", () => {
    const { container, vt } = createTerminalEnv(50, 6);
    vt.write("$ hel");
    vt.renderNow();
    // Confirm epoch 1 with 'o'
    assert.equal(vt.predictInput("o"), false);
    vt.write("o");
    vt.flushImmediate(0);
    assert.equal(vt.cx, 6);

    // Move left twice, insert 'l' mid-word ("helo" -> "hello"), move right twice
    assert.equal(vt.predictInput("\x1b[D"), true);
    assert.equal(vt.predictInput("\x1bOD"), true);
    assert.equal(vt.predictInput("l"), true);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "$ hello");
    assert.equal(vt.predictInput("\x1b[C"), true);
    assert.equal(vt.predictInput("\x1bOC"), true);
    assert.equal(vt._displayCursor().col, 7);

    // Move left once and mid-line backspace 'l' ("hello" -> "helo")
    assert.equal(vt.predictInput("\x1b[D"), true);
    assert.equal(vt.predictInput("\x7f"), true);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "$ helo");

    // Reconcile when guest confirms final "$ helo" with cursor at col 5
    vt.write("\x1b[?25l\r$ helo\x1b[K\x1b[6G\x1b[?25h");
    vt.flushImmediate(0);
    assert.equal(vt.pendingPredictionCount, 0);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "$ helo");

    // Box border protection: never shift into right-side '│' border
    vt.write("\r$ ab│\x1b[K\x1b[5G");
    vt.flushImmediate(0);
    assert.equal(vt.predictInput("c"), false);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "$ ab│");
  });

  it("keeps epochs tentative until confirmed, protects silent prompts, and underlines only slow stalls", async () => {
    const { container, vt } = createTerminalEnv(50, 6);
    let now = 1000;
    vt._nowMs = () => now;
    vt._predFlagThresholdMs = 250;
    vt._predTimeoutMs = 40;

    // Silent (e.g. password) prompt: tentative predictions never confirm or render
    vt.write("Password: ");
    vt.renderNow();
    assert.equal(vt.predictInput("s"), false);
    assert.equal(vt.predictInput("e"), false);
    assert.equal(
      activeRowDivs(container)[0].textContent.trimEnd(),
      "Password:",
    );

    // Alt-screen: never speculate
    vt.write("\x1b[?1049h$ ");
    vt.renderNow();
    assert.equal(vt.predictInput("x"), false);
    vt.write("\x1b[?1049l");

    // Confirm a new epoch on a generic prompt "> "
    vt.reset();
    vt.write("> ");
    vt.renderNow();
    assert.equal(vt.predictInput("a"), false);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), ">");
    vt.write("a");
    vt.flushImmediate(0);
    assert.equal(vt.pendingPredictionCount, 0);

    // Next key 'b' renders immediately with no underline under 250ms
    now += 10;
    assert.equal(vt.predictInput("b"), true);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "> ab");
    assert.equal(
      activeRowDivs(container)[0].children.some(
        (s) => s.style.textDecoration === "underline",
      ),
      false,
    );

    // Past 250ms stall threshold: unconfirmed 'b' gets subtle underline
    now += 260;
    vt._markRowDirty(0);
    vt.renderNow();
    assert.equal(
      activeRowDivs(container)[0].children.some(
        (s) => s.textContent === "b" && s.style.textDecoration === "underline",
      ),
      true,
    );

    // Contradiction: guest echoes 'Z' instead of 'b' -> immediate rollback & tentative epoch
    vt.write("Z");
    vt.flushImmediate(0);
    assert.equal(vt.pendingPredictionCount, 0);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "> aZ");
    // New epoch after contradiction is tentative again until confirmed
    assert.equal(vt.predictInput("q"), false);
    vt.write("q");
    vt.flushImmediate(0);

    // Timeout rollback when guest stops responding
    vt._predTimeoutMs = 30;
    assert.equal(vt.predictInput("w"), true);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "> aZqw");
    await sleep(50);
    assert.equal(vt.pendingPredictionCount, 0);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "> aZq");
  });

  it("predicts on rows with right-aligned non-dim status text and supports Delete (CSI 3~)", () => {
    const { container, vt } = createTerminalEnv(60, 6);
    // Simulate a prompt with right-aligned non-dim hint text near the right margin (e.g. zsh RPROMPT / TUI hint)
    vt.write("$ ");
    vt.write("\x1b[1;48H\x1b[38;5;245m[RIGHT HINT]\x1b[39m");
    vt.write("\x1b[1;3H");
    vt.renderNow();
    assert.equal(vt.cx, 2);

    const epBefore = vt._predEpoch;
    // Key 0 must NOT bump epoch due to right-aligned text at col 58
    assert.equal(vt.predictInput("h"), false);
    assert.equal(vt._predEpoch, epBefore);
    // Guest echoes 'h' and clears right hint
    vt.write("\r$ h\x1b[K\x1b[4G");
    vt.flushImmediate(0);
    assert.equal(vt._confirmedEpoch, epBefore);

    // Subsequent keys predict immediately
    assert.equal(vt.predictInput("e"), true);
    assert.equal(vt.predictInput("l"), true);
    assert.equal(vt.predictInput("l"), true);
    assert.equal(vt.predictInput("o"), true);
    assert.equal(activeRowDivs(container)[0].textContent.trimEnd(), "$ hello");

    // Re-add right-aligned hint and confirm ground truth
    vt.write("\r$ hello");
    vt.write("\x1b[1;48H[RIGHT HINT]\x1b[1;8H");
    vt.flushImmediate(0);
    assert.equal(vt.pendingPredictionCount, 0);

    // ArrowRight at end of editable segment must NOT walk across spaces into right hint
    assert.equal(vt.predictInput("\x1b[C"), false);

    // Move left 3 times (onto 'l'), then Delete (\x1b[3~) -> shifts only editable segment, preserves right hint and epoch
    assert.equal(vt.predictInput("\x1b[D"), true);
    assert.equal(vt.predictInput("\x1b[D"), true);
    assert.equal(vt.predictInput("\x1b[D"), true);
    assert.equal(vt.predictInput("\x1b[3~"), true);
    assert.equal(vt._predEpoch, epBefore);
    assert.match(
      activeRowDivs(container)[0].textContent,
      /^\$ helo\s+\[RIGHT HINT\]/,
    );

    // Typing immediately after Delete predicts in the same confirmed epoch!
    assert.equal(vt.predictInput("X"), true);
    assert.match(
      activeRowDivs(container)[0].textContent,
      /^\$ heXlo\s+\[RIGHT HINT\]/,
    );
  });

  it("handles Kitty keyboard protocol, modifyOtherKeys, bracketed paste, and encodes Shift+Enter/Shift+Tab", () => {
    const replies = [];
    const { container } = createTerminalEnv(80, 24);
    const vt = new VT100Terminal(container, 80, 24, {
      onReply: (r) => replies.push(r),
    });

    // Save cursor at (3, 1), move to (10, 2), send Kitty push/modifyOtherKeys:
    // neither must corrupt cursor position or SGR style.
    vt.write("\x1b[2;4H\x1b[s\x1b[3;11H");
    vt.write("\x1b[?u\x1b[c");
    assert.deepEqual(replies, ["\x1b[?0u", "\x1b[?62;22c"]);
    vt.write("\x1b[>5u\x1b[?2004h");
    assert.equal(vt.cx, 10);
    assert.equal(vt.cy, 2);
    assert.equal(vt.kittyKeyboardFlags, 5);
    assert.equal(vt.bracketedPaste, true);

    // Key encoding under Kitty protocol: Shift+Enter, Ctrl+Enter, Alt+Enter, Shift+Tab, modified arrows
    const encode = VT100Terminal.encodeKey;
    const kittyModes = {
      kittyKeyboardFlags: vt.kittyKeyboardFlags,
      modifyOtherKeys: vt.modifyOtherKeys,
    };
    assert.equal(encode({ key: "Enter" }, kittyModes), "\r");
    assert.equal(
      encode({ key: "Enter", shiftKey: true }, kittyModes),
      "\x1b[13;2u",
    );
    assert.equal(
      encode({ key: "Enter", ctrlKey: true }, kittyModes),
      "\x1b[13;5u",
    );
    assert.equal(encode({ key: "Enter", altKey: true }, kittyModes), "\x1b\r");
    assert.equal(encode({ key: "Tab", shiftKey: true }, kittyModes), "\x1b[Z");
    assert.equal(
      encode({ key: "ArrowLeft", ctrlKey: true }, kittyModes),
      "\x1b[1;5D",
    );
    assert.equal(
      encode({ key: "Backspace", altKey: true }, kittyModes),
      "\x1b\x7f",
    );

    // Pop Kitty stack and test modifyOtherKeys fallback without corrupting SGR underline/dim
    vt.write("\x1b[<u\x1b[>4;2m\x1b[?2004l");
    assert.equal(vt.kittyKeyboardFlags, 0);
    assert.equal(vt.modifyOtherKeys, 2);
    assert.equal(vt.bracketedPaste, false);
    assert.equal(vt.style.underline, false);
    assert.equal(vt.style.dim, false);

    const mokModes = {
      kittyKeyboardFlags: vt.kittyKeyboardFlags,
      modifyOtherKeys: vt.modifyOtherKeys,
    };
    assert.equal(
      encode({ key: "Enter", shiftKey: true }, mokModes),
      "\x1b[27;2;13~",
    );
    assert.equal(
      encode({ key: "Enter", ctrlKey: true }, mokModes),
      "\x1b[27;5;13~",
    );
    assert.equal(encode({ key: "Tab", shiftKey: true }, mokModes), "\x1b[Z");

    // Disable modifyOtherKeys -> plain shell Shift+Enter sends \r, Shift+Tab still sends \x1b[Z
    vt.write("\x1b[>4;0m");
    assert.equal(vt.modifyOtherKeys, 0);
    assert.equal(encode({ key: "Enter", shiftKey: true }, {}), "\r");
    assert.equal(encode({ key: "Tab", shiftKey: true }, {}), "\x1b[Z");
  });
});

// ---- relay-net.js tests ----

describe("relay-net.js", () => {
  it("encodes and decodes UDP frames and rejects invalid ports, hosts, and lengths", () => {
    const payload = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
    const frame = encodeUdpFrame("10.77.0.10", 4242, payload);
    assert.deepEqual(
      Array.from(frame.subarray(0, 6)),
      [10, 77, 0, 10, 0x10, 0x92],
    );

    const decoded = decodeUdpFrame(frame);
    assert.equal(decoded.host, "10.77.0.10");
    assert.equal(decoded.port, 4242);
    assert.deepEqual(Array.from(decoded.payload), [0xde, 0xad, 0xbe, 0xef]);

    // Empty payload roundtrip
    const emptyFrame = encodeUdpFrame("10.77.0.10", 1, new Uint8Array(0));
    assert.equal(emptyFrame.byteLength, 6);
    const decodedEmpty = decodeUdpFrame(emptyFrame);
    assert.equal(decodedEmpty.port, 1);
    assert.equal(decodedEmpty.payload.byteLength, 0);

    // Max payload boundary (65507 succeeds, 65508 fails)
    const maxFrame = encodeUdpFrame("10.77.0.10", 65535, new Uint8Array(65507));
    assert.equal(maxFrame.byteLength, 6 + 65507);
    assert.equal(decodeUdpFrame(maxFrame).payload.byteLength, 65507);

    assert.throws(() =>
      encodeUdpFrame("10.77.0.10", 4242, new Uint8Array(65508)),
    );
    assert.throws(() => encodeUdpFrame("10.77.0.10", 0, payload));
    assert.throws(() => encodeUdpFrame("10.77.0.10", 65536, payload));
    assert.throws(() => encodeUdpFrame("10..0.1", 4242, payload));
    assert.throws(() => encodeUdpFrame("::1", 4242, payload));

    // decodeUdpFrame rejections
    assert.equal(decodeUdpFrame(new Uint8Array([1, 2, 3])), null);
    assert.equal(
      decodeUdpFrame(new Uint8Array([10, 77, 0, 10, 0, 0, 1])),
      null,
    );
    const oversizedBuf = new Uint8Array(6 + 65508);
    oversizedBuf.set([10, 77, 0, 10, 0x10, 0x92], 0);
    assert.equal(decodeUdpFrame(oversizedBuf), null);
  });

  it("stops reconnecting on terminal close codes 4001 (expired) and 4002 (quota)", async () => {
    for (const [code, expectedStatus] of [
      [4001, "expired"],
      [4002, "quota"],
    ]) {
      const { MockWebSocket, instances } = createMockWebSocketClass();
      const statuses = [];
      const backend = createVakhtaRelayNetBackend({
        wsUrl: "wss://relay.test/ws/udp?ticket=t1",
        onStatus: (s) => statuses.push(s),
        WebSocketImpl: MockWebSocket,
        backoffInitialMs: 15,
        backoffMaxMs: 60,
        stableOpenMs: 50,
      });

      assert.equal(instances.length, 1);
      instances[0].open();
      instances[0].close(code, expectedStatus);

      assert.equal(statuses.at(-1), expectedStatus);
      await sleep(60);
      assert.equal(
        instances.length,
        1,
        `must not reconnect after close code ${code}`,
      );

      // Sending on a flow also must not reopen the expired/quota socket
      const flow = backend.udp(
        { host: "10.77.0.10", port: 4242 },
        { onMessage() {}, onClose() {} },
      );
      flow.send(new Uint8Array([1, 2, 3]));
      await sleep(30);
      assert.equal(instances.length, 1);
      backend.close();
    }
  });

  it("uses exponential backoff on transient close, preserves frame if send() throws, and clears stale pendingSend on setWsUrl()", async () => {
    const { MockWebSocket, instances } = createMockWebSocketClass();
    const statuses = [];
    const backend = createVakhtaRelayNetBackend({
      wsUrl: "wss://relay.test/ws/udp?ticket=t1",
      onStatus: (s) => statuses.push(s),
      WebSocketImpl: MockWebSocket,
      backoffInitialMs: 25,
      backoffMaxMs: 100,
      stableOpenMs: 60,
    });

    const received = [];
    const flow = backend.udp(
      { host: "10.77.0.10", port: 4242 },
      {
        onMessage: (buf) => received.push(buf),
        onClose() {},
      },
    );

    // Queue a frame while socket is CONNECTING
    flow.send(new Uint8Array([0xaa, 0xbb]));
    assert.equal(instances.length, 1);

    // Make first send() throw during open flush -> frame must NOT be lost!
    let failOnce = true;
    instances[0].sendHook = () => {
      if (failOnce) {
        failOnce = false;
        throw new Error("transient send error");
      }
    };
    instances[0].open();
    assert.equal(instances[0].sent.length, 0);

    // Transient close -> reconnects after ~25ms backoff and flushes preserved frame
    const t0 = Date.now();
    instances[0].close(1006, "abnormal");
    assert.equal(statuses.at(-1), "reconnecting");
    await sleep(45);
    assert.equal(instances.length, 2);
    assert.ok(Date.now() - t0 >= 20);

    instances[1].open();
    assert.equal(
      instances[1].sent.length,
      1,
      "frame preserved across failed send and re-flushed on reconnect",
    );
    assert.deepEqual(
      Array.from(decodeUdpFrame(instances[1].sent[0]).payload),
      [0xaa, 0xbb],
    );

    // RX single-flow delivery works cleanly
    const rxFrame = encodeUdpFrame(
      "10.77.0.10",
      4242,
      new Uint8Array([1, 2, 3, 4]),
    );
    instances[1].receiveBinary(rxFrame);
    assert.equal(received.length, 1);
    assert.deepEqual(Array.from(received[0]), [1, 2, 3, 4]);

    // Second immediate transient close (before stableOpenMs) doubles backoff (~50ms)
    instances[1].close(1006, "drop2");
    await sleep(30);
    assert.equal(
      instances.length,
      2,
      "second reconnect should wait longer than initial 25ms backoff",
    );
    await sleep(40);
    assert.equal(instances.length, 3);

    // Queue a frame while socket 3 is connecting, then switch URL via setWsUrl()
    flow.send(new Uint8Array([0xde, 0xad]));
    backend.setWsUrl("wss://relay.test/ws/udp?ticket=t2");
    assert.equal(instances.length, 4);
    instances[3].open();
    assert.equal(
      instances[3].sent.length,
      0,
      "setWsUrl must clear stale pendingSend frames from previous URL",
    );

    // Direct send() throw on OPEN socket queues the frame instead of dropping it
    instances[3].sendHook = () => {
      throw new Error("socket write failed");
    };
    flow.send(new Uint8Array([0xca, 0xfe]));
    instances[3].sendHook = null;

    // Wait past stableOpenMs so backoff resets to initial 25ms, then close & verify fast reconnect + queued frame delivery
    await sleep(70);
    instances[3].close(1006, "post-stable-drop");
    await sleep(40);
    assert.equal(instances.length, 5, "backoff reset after stable open");
    instances[4].open();
    assert.equal(instances[4].sent.length, 1);
    assert.deepEqual(
      Array.from(decodeUdpFrame(instances[4].sent[0]).payload),
      [0xca, 0xfe],
    );

    // Multi-flow RX delivers isolated copies to each flow
    const received2 = [];
    const flow2 = backend.udp(
      { host: "10.77.0.10", port: 4242 },
      {
        onMessage: (buf) => received2.push(buf),
        onClose() {},
      },
    );
    instances[4].receiveBinary(
      encodeUdpFrame("10.77.0.10", 4242, new Uint8Array([9, 8, 7])),
    );
    assert.equal(received.length, 2);
    assert.equal(received2.length, 1);
    assert.notStrictEqual(
      received[1].buffer,
      received2[0].buffer,
      "multi-flow RX must isolate copies",
    );
    flow2.close();

    backend.close();
  });

  it("recovers from Wi-Fi/cellular handover and half-open zombie sockets via VKHB heartbeat and network hints", async () => {
    const { MockWebSocket, instances } = createMockWebSocketClass();
    const statuses = [];
    const backend = createVakhtaRelayNetBackend({
      wsUrl: "wss://relay.test/ws/udp?ticket=mob1",
      onStatus: (s) => statuses.push(s),
      WebSocketImpl: MockWebSocket,
      backoffInitialMs: 40,
      backoffMaxMs: 200,
      stableOpenMs: 500,
      heartbeatIntervalMs: 0, // driven explicitly via handleNetworkChange / probe
      heartbeatTimeoutMs: 40,
      handoverProbeTimeoutMs: 35,
    });

    const received = [];
    const flow = backend.udp(
      { host: "10.77.0.10", port: 4242 },
      { onMessage: (b) => received.push(b), onClose() {} },
    );
    assert.equal(instances.length, 1);
    instances[0].open();
    // Server proves VKHB heartbeat capability by echoing the probe frame
    instances[0].receiveBinary(HEARTBEAT_FRAME);

    // Simulate Wi-Fi -> cellular handover: connection-change sends a VKHB probe on the open socket.
    // If the old interface is dead (no echo arrives within handoverProbeTimeoutMs), evict the zombie socket immediately.
    backend.handleNetworkChange("connection-change");
    assert.equal(instances[0].sent.length, 1);
    assert.deepEqual(
      Array.from(instances[0].sent[0]),
      Array.from(HEARTBEAT_FRAME),
    );
    await sleep(55);
    assert.equal(
      instances.length,
      2,
      "half-open zombie socket must be replaced after handover probe timeout",
    );

    // On the healthy new socket, echoing VKHB cancels the watchdog and keeps the socket alive.
    instances[1].open();
    backend.handleNetworkChange("visible");
    assert.equal(instances[1].sent.length, 1);
    instances[1].receiveBinary(HEARTBEAT_FRAME);
    await sleep(55);
    assert.equal(
      instances.length,
      2,
      "healthy socket replying to VKHB must remain open",
    );
    assert.equal(
      received.length,
      0,
      "VKHB heartbeat echo must not leak into UDP flows",
    );

    // Simulate subway tunnel: offline -> socket drops -> backoff -> online cancels backoff immediately.
    backend.handleNetworkChange("offline");
    assert.equal(statuses.at(-1), "offline");
    instances[1].close(1006, "tunnel drop");
    // Ring-buffer behavior: queueing > 64 frames during blackout retains the newest packet
    for (let i = 0; i < 70; i += 1) {
      flow.send(new Uint8Array([i]));
    }
    backend.handleNetworkChange("online");
    assert.equal(
      instances.length,
      3,
      "online event must bypass exponential backoff and reconnect immediately",
    );
    instances[2].open();
    assert.equal(instances[2].sent.length, 64);
    assert.equal(
      decodeUdpFrame(instances[2].sent[0]).payload[0],
      6,
      "oldest stale packets dropped first",
    );
    assert.equal(
      decodeUdpFrame(instances[2].sent[63]).payload[0],
      69,
      "newest packet preserved",
    );

    flow.close();
    backend.close();
  });
});
