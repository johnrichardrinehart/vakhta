// Zero-dependency VT100/ANSI screen-grid terminal renderer for vakhta tabnet.
// Supports 2D cursor positioning, alternate screen (?1049h/l), scroll regions,
// SGR 16/256/truecolor attributes, synchronized output (?2026h/l), and resize
// so full-screen TUI tools such as `omp` render natively inside the browser.
(() => {
  "use strict";

  const ANSI16 = [
    "#181a24",
    "#f38ba8",
    "#a6e3a1",
    "#f9e2af",
    "#89b4fa",
    "#cba6f7",
    "#94e2d5",
    "#cdd6f4",
    "#585b70",
    "#f38ba8",
    "#a6e3a1",
    "#f9e2af",
    "#89b4fa",
    "#f5c2e7",
    "#94e2d5",
    "#ffffff",
  ];

  const DEFAULT_STYLE = Object.freeze({
    fg: "",
    bg: "",
    bold: false,
    dim: false,
    italic: false,
    underline: false,
    inverse: false,
  });

  const DEFAULT_BLANK_CELL = Object.freeze({
    ch: " ",
    style: DEFAULT_STYLE,
  });

  const MAX_STYLE_CACHE = 2048;
  const STYLE_CACHE = new Map();

  function color256(n) {
    if (n < 0 || n > 255) return "";
    if (n < 16) return ANSI16[n];
    if (n >= 232) {
      const v = 8 + (n - 232) * 10;
      return `rgb(${v},${v},${v})`;
    }
    const idx = n - 16;
    const r = Math.floor(idx / 36);
    const g = Math.floor((idx % 36) / 6);
    const b = idx % 6;
    const steps = [0, 95, 135, 175, 215, 255];
    return `rgb(${steps[r]},${steps[g]},${steps[b]})`;
  }

  function cloneStyle(s) {
    return {
      fg: s.fg,
      bg: s.bg,
      bold: s.bold,
      dim: s.dim,
      italic: s.italic,
      underline: s.underline,
      inverse: s.inverse,
    };
  }

  function defaultStyle() {
    return {
      fg: "",
      bg: "",
      bold: false,
      dim: false,
      italic: false,
      underline: false,
      inverse: false,
    };
  }

  function styleKey(s) {
    return `${s.fg}|${s.bg}|${s.bold ? 1 : 0}${s.dim ? 1 : 0}${s.italic ? 1 : 0}${s.underline ? 1 : 0}${s.inverse ? 1 : 0}`;
  }

  function isDefaultStyle(s) {
    return (
      !s ||
      s === DEFAULT_STYLE ||
      (!s.fg &&
        !s.bg &&
        !s.bold &&
        !s.dim &&
        !s.italic &&
        !s.underline &&
        !s.inverse)
    );
  }

  function internStyle(s) {
    if (isDefaultStyle(s)) return DEFAULT_STYLE;
    const key = styleKey(s);
    const cached = STYLE_CACHE.get(key);
    if (cached) return cached;
    if (STYLE_CACHE.size >= MAX_STYLE_CACHE) STYLE_CACHE.clear();
    const frozen = Object.freeze({
      fg: s.fg,
      bg: s.bg,
      bold: s.bold,
      dim: s.dim,
      italic: s.italic,
      underline: s.underline,
      inverse: s.inverse,
    });
    STYLE_CACHE.set(key, frozen);
    return frozen;
  }

  function blankCell(style) {
    if (isDefaultStyle(style)) return DEFAULT_BLANK_CELL;
    return { ch: " ", style: internStyle(style) };
  }

  function makeRow(cols, style) {
    const row = new Array(cols);
    const cell = blankCell(style);
    for (let i = 0; i < cols; i += 1) row[i] = cell;
    return row;
  }

  class VT100Terminal {
    constructor(containerEl, cols = 100, rows = 30) {
      this.el = containerEl;
      this.cols = Math.max(20, cols);
      this.rows = Math.max(6, rows);
      this.scrollback = [];
      this.maxScrollback = 800;
      this.grid = this._newGrid(this.cols, this.rows);
      this.altGrid = null;
      this.altState = null;
      this.inAltScreen = false;
      this.cx = 0;
      this.cy = 0;
      this.saved = { cx: 0, cy: 0, style: DEFAULT_STYLE };
      this.scrollTop = 0;
      this.scrollBottom = this.rows - 1;
      this.style = defaultStyle();
      this._internedStyle = DEFAULT_STYLE;
      this.cursorVisible = true;
      this.syncDepth = 0;
      this.pendingWrap = false;
      this.parseState = "text";
      this.escBuf = "";
      this._rafId = 0;
      this._rafIsTimeout = false;
      this._dirty = false;
      this._lastRenderAt = 0;
      // Incremental DOM state
      this._scrollbackEl = null;
      this._viewportEl = null;
      this._rowEls = [];
      this._dirtyRows = new Uint8Array(this.rows);
      this._dirtyRows.fill(1);
      this._pendingScrollback = [];
      this._scrollbackReset = false;
      this._forceScrollToBottom = true;
      this._wasInAltScreen = false;
      this._prevCursorRow = -1;
      this._prevCursorCol = -1;
      this._prevCursorVisible = true;
    }

    _doc() {
      return this.el?.ownerDocument || globalThis.document;
    }

    _newGrid(cols, rows) {
      const g = new Array(rows);
      for (let r = 0; r < rows; r += 1) g[r] = makeRow(cols);
      return g;
    }

    _markRowDirty(r) {
      if (r >= 0 && r < this._dirtyRows.length) {
        this._dirtyRows[r] = 1;
      }
    }

    _markRowsRangeDirty(from, to) {
      const start = Math.max(0, from);
      const end = Math.min(this._dirtyRows.length - 1, to);
      for (let r = start; r <= end; r += 1) {
        this._dirtyRows[r] = 1;
      }
    }

    _markAllRowsDirty() {
      this._dirtyRows.fill(1);
    }

    scrollToBottom() {
      this._forceScrollToBottom = true;
      if (this.el && !this.inAltScreen) {
        this.el.scrollTop = this.el.scrollHeight;
      }
    }

    reset() {
      this.scrollback = [];
      this._pendingScrollback.length = 0;
      this._scrollbackReset = true;
      this._forceScrollToBottom = true;
      this.inAltScreen = false;
      this.altGrid = null;
      this.altState = null;
      this.grid = this._newGrid(this.cols, this.rows);
      this.cx = 0;
      this.cy = 0;
      this.scrollTop = 0;
      this.scrollBottom = this.rows - 1;
      this.style = defaultStyle();
      this._internedStyle = DEFAULT_STYLE;
      this.cursorVisible = true;
      this.syncDepth = 0;
      this.pendingWrap = false;
      this.parseState = "text";
      this.escBuf = "";
      this._markAllRowsDirty();
      this._scheduleRender();
    }

    resize(cols, rows) {
      const nc = Math.max(20, Math.min(240, Math.floor(cols)));
      const nr = Math.max(6, Math.min(100, Math.floor(rows)));
      if (nc === this.cols && nr === this.rows) return;
      const resizeGrid = (oldGrid) => {
        const ng = this._newGrid(nc, nr);
        const copyRows = Math.min(oldGrid.length, nr);
        for (let r = 0; r < copyRows; r += 1) {
          const copyCols = Math.min(oldGrid[r].length, nc);
          for (let c = 0; c < copyCols; c += 1) {
            ng[r][c] = oldGrid[r][c];
          }
        }
        return ng;
      };
      this.grid = resizeGrid(this.grid);
      if (this.altGrid) this.altGrid = resizeGrid(this.altGrid);
      this.cols = nc;
      this.rows = nr;
      this.scrollTop = 0;
      this.scrollBottom = nr - 1;
      this.cx = Math.min(this.cx, nc - 1);
      this.cy = Math.min(this.cy, nr - 1);
      this.pendingWrap = false;
      this._dirtyRows = new Uint8Array(nr);
      this._dirtyRows.fill(1);
      this._scheduleRender();
    }

    write(text) {
      for (let i = 0; i < text.length; i += 1) {
        const ch = text[i];
        const code = ch.charCodeAt(0);
        if (this.parseState === "text") {
          if (code === 0x1b) {
            this.parseState = "esc";
            this.escBuf = "";
          } else if (code === 0x0d) {
            this.cx = 0;
            this.pendingWrap = false;
          } else if (code === 0x0a || code === 0x0b || code === 0x0c) {
            this._lineFeed();
          } else if (code === 0x08) {
            this.pendingWrap = false;
            if (this.cx > 0) this.cx -= 1;
          } else if (code === 0x09) {
            this.pendingWrap = false;
            this.cx = Math.min(
              this.cols - 1,
              (Math.floor(this.cx / 8) + 1) * 8,
            );
          } else if (
            code === 0x07 ||
            code === 0x00 ||
            code === 0x0e ||
            code === 0x0f
          ) {
            // BEL / NUL / SI / SO ignored
          } else if (code >= 0x20) {
            // Handle surrogate pairs (emoji/symbols) cleanly as a single glyph.
            let glyph = ch;
            if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
              glyph += text[i + 1];
              i += 1;
            }
            this._putChar(glyph);
          }
        } else if (this.parseState === "esc") {
          if (ch === "[") {
            this.parseState = "csi";
            this.escBuf = "";
          } else if (ch === "]") {
            this.parseState = "osc";
            this.escBuf = "";
          } else if (ch === "P" || ch === "_" || ch === "^") {
            this.parseState = "st";
            this.escBuf = "";
          } else if (ch === "(" || ch === ")" || ch === "*" || ch === "+") {
            this.parseState = "charset";
          } else if (ch === "7") {
            this.saved = {
              cx: this.cx,
              cy: this.cy,
              style: this._internedStyle,
            };
            this.parseState = "text";
          } else if (ch === "8") {
            this.cx = Math.min(this.cols - 1, this.saved.cx);
            this.cy = Math.min(this.rows - 1, this.saved.cy);
            this.style = cloneStyle(this.saved.style);
            this._internedStyle = internStyle(this.style);
            this.pendingWrap = false;
            this.parseState = "text";
          } else if (ch === "M") {
            this._reverseIndex();
            this.parseState = "text";
          } else if (ch === "D") {
            this._lineFeed();
            this.parseState = "text";
          } else if (ch === "E") {
            this.cx = 0;
            this._lineFeed();
            this.parseState = "text";
          } else if (ch === "c") {
            this.reset();
            this.parseState = "text";
          } else {
            this.parseState = "text";
          }
        } else if (this.parseState === "charset") {
          this.parseState = "text";
        } else if (this.parseState === "osc" || this.parseState === "st") {
          if (code === 0x07) {
            this.parseState = "text";
          } else if (code === 0x1b) {
            this.parseState = "osc_esc";
          }
        } else if (this.parseState === "osc_esc") {
          this.parseState = ch === "\\" ? "text" : "osc";
        } else if (this.parseState === "csi") {
          if (code >= 0x40 && code <= 0x7e) {
            this._handleCsi(this.escBuf, ch);
            this.parseState = "text";
          } else {
            this.escBuf += ch;
            if (this.escBuf.length > 128) this.parseState = "text";
          }
        }
      }
      if (this.syncDepth === 0) this._scheduleRender();
    }

    _putChar(glyph) {
      if (this.pendingWrap) {
        this.cx = 0;
        this._lineFeed();
      }
      this.grid[this.cy][this.cx] = {
        ch: glyph,
        style: this._internedStyle,
      };
      this._markRowDirty(this.cy);
      if (this.cx >= this.cols - 1) {
        this.pendingWrap = true;
      } else {
        this.cx += 1;
      }
    }

    _lineFeed() {
      this.pendingWrap = false;
      if (this.cy === this.scrollBottom) {
        this._scrollUp(1);
      } else if (this.cy < this.rows - 1) {
        this.cy += 1;
      }
    }

    _reverseIndex() {
      this.pendingWrap = false;
      if (this.cy === this.scrollTop) {
        this._scrollDown(1);
      } else if (this.cy > 0) {
        this.cy -= 1;
      }
    }

    _scrollUp(n) {
      const count = Math.max(1, n);
      for (let k = 0; k < count; k += 1) {
        const removed = this.grid.splice(this.scrollTop, 1)[0];
        if (!this.inAltScreen && this.scrollTop === 0 && removed) {
          this.scrollback.push(removed);
          if (this.scrollback.length > this.maxScrollback) {
            this.scrollback.shift();
          }
          this._pendingScrollback.push(removed);
          if (this._pendingScrollback.length > this.maxScrollback) {
            this._pendingScrollback.shift();
          }
        }
        this.grid.splice(this.scrollBottom, 0, makeRow(this.cols));
      }
      this._markRowsRangeDirty(this.scrollTop, this.scrollBottom);
    }

    _scrollDown(n) {
      const count = Math.max(1, n);
      for (let k = 0; k < count; k += 1) {
        this.grid.splice(this.scrollBottom, 1);
        this.grid.splice(this.scrollTop, 0, makeRow(this.cols));
      }
      this._markRowsRangeDirty(this.scrollTop, this.scrollBottom);
    }

    _handleCsi(rawParams, cmd) {
      const isPrivate = rawParams.startsWith("?");
      const cleaned = rawParams.replace(/^[?>=<]/, "");
      const parts = cleaned === "" ? [] : cleaned.split(";");
      const p = (idx, def = 0) => {
        const v = Number.parseInt(parts[idx] ?? "", 10);
        return Number.isNaN(v) ? def : v;
      };

      if (isPrivate) {
        if (cmd === "h" || cmd === "l") {
          const enable = cmd === "h";
          for (const part of parts) {
            const mode = Number.parseInt(part, 10);
            if (mode === 25) {
              this.cursorVisible = enable;
            } else if (mode === 1049 || mode === 1047 || mode === 47) {
              this._setAltScreen(enable, mode === 1049);
            } else if (mode === 2026) {
              this.syncDepth = enable
                ? this.syncDepth + 1
                : Math.max(0, this.syncDepth - 1);
              if (this.syncDepth === 0) this._scheduleRender();
            }
          }
        }
        return;
      }

      this.pendingWrap = false;
      switch (cmd) {
        case "A":
          this.cy = Math.max(this.scrollTop, this.cy - Math.max(1, p(0, 1)));
          break;
        case "B":
          this.cy = Math.min(this.scrollBottom, this.cy + Math.max(1, p(0, 1)));
          break;
        case "C":
          this.cx = Math.min(this.cols - 1, this.cx + Math.max(1, p(0, 1)));
          break;
        case "D":
          this.cx = Math.max(0, this.cx - Math.max(1, p(0, 1)));
          break;
        case "E":
          this.cx = 0;
          this.cy = Math.min(this.scrollBottom, this.cy + Math.max(1, p(0, 1)));
          break;
        case "F":
          this.cx = 0;
          this.cy = Math.max(this.scrollTop, this.cy - Math.max(1, p(0, 1)));
          break;
        case "G":
          this.cx = Math.max(0, Math.min(this.cols - 1, p(0, 1) - 1));
          break;
        case "d":
          this.cy = Math.max(0, Math.min(this.rows - 1, p(0, 1) - 1));
          break;
        case "H":
        case "f":
          this.cy = Math.max(0, Math.min(this.rows - 1, p(0, 1) - 1));
          this.cx = Math.max(0, Math.min(this.cols - 1, p(1, 1) - 1));
          break;
        case "J": {
          const mode = p(0, 0);
          const cell = blankCell(this._internedStyle);
          if (mode === 0) {
            for (let c = this.cx; c < this.cols; c += 1)
              this.grid[this.cy][c] = cell;
            for (let r = this.cy + 1; r < this.rows; r += 1)
              this.grid[r] = makeRow(this.cols, this._internedStyle);
            this._markRowsRangeDirty(this.cy, this.rows - 1);
          } else if (mode === 1) {
            for (let r = 0; r < this.cy; r += 1)
              this.grid[r] = makeRow(this.cols, this._internedStyle);
            for (let c = 0; c <= this.cx; c += 1) this.grid[this.cy][c] = cell;
            this._markRowsRangeDirty(0, this.cy);
          } else if (mode === 2 || mode === 3) {
            this.grid = this._newGrid(this.cols, this.rows);
            this._markAllRowsDirty();
            if (mode === 3 && !this.inAltScreen) {
              this.scrollback = [];
              this._pendingScrollback.length = 0;
              this._scrollbackReset = true;
              this._forceScrollToBottom = true;
            }
          }
          break;
        }
        case "K": {
          const mode = p(0, 0);
          const cell = blankCell(this._internedStyle);
          if (mode === 0) {
            for (let c = this.cx; c < this.cols; c += 1)
              this.grid[this.cy][c] = cell;
          } else if (mode === 1) {
            for (let c = 0; c <= this.cx; c += 1) this.grid[this.cy][c] = cell;
          } else if (mode === 2) {
            this.grid[this.cy] = makeRow(this.cols, this._internedStyle);
          }
          this._markRowDirty(this.cy);
          break;
        }
        case "L": {
          const n = Math.max(1, p(0, 1));
          if (this.cy >= this.scrollTop && this.cy <= this.scrollBottom) {
            for (let k = 0; k < n; k += 1) {
              this.grid.splice(this.scrollBottom, 1);
              this.grid.splice(
                this.cy,
                0,
                makeRow(this.cols, this._internedStyle),
              );
            }
            this._markRowsRangeDirty(this.cy, this.scrollBottom);
          }
          break;
        }
        case "M": {
          const n = Math.max(1, p(0, 1));
          if (this.cy >= this.scrollTop && this.cy <= this.scrollBottom) {
            for (let k = 0; k < n; k += 1) {
              this.grid.splice(this.cy, 1);
              this.grid.splice(
                this.scrollBottom,
                0,
                makeRow(this.cols, this._internedStyle),
              );
            }
            this._markRowsRangeDirty(this.cy, this.scrollBottom);
          }
          break;
        }
        case "P": {
          const n = Math.max(1, p(0, 1));
          const row = this.grid[this.cy];
          const cell = blankCell(this._internedStyle);
          row.splice(this.cx, n);
          while (row.length < this.cols) row.push(cell);
          this._markRowDirty(this.cy);
          break;
        }
        case "@": {
          const n = Math.max(1, p(0, 1));
          const row = this.grid[this.cy];
          const cell = blankCell(this._internedStyle);
          for (let k = 0; k < n; k += 1) row.splice(this.cx, 0, cell);
          row.length = this.cols;
          this._markRowDirty(this.cy);
          break;
        }
        case "X": {
          const n = Math.max(1, p(0, 1));
          const cell = blankCell(this._internedStyle);
          for (let c = this.cx; c < Math.min(this.cols, this.cx + n); c += 1) {
            this.grid[this.cy][c] = cell;
          }
          this._markRowDirty(this.cy);
          break;
        }
        case "S":
          this._scrollUp(Math.max(1, p(0, 1)));
          break;
        case "T":
          this._scrollDown(Math.max(1, p(0, 1)));
          break;
        case "r": {
          const top = Math.max(0, p(0, 1) - 1);
          const bot = Math.min(
            this.rows - 1,
            (parts.length >= 2 ? p(1, this.rows) : this.rows) - 1,
          );
          if (top < bot) {
            this.scrollTop = top;
            this.scrollBottom = bot;
          } else {
            this.scrollTop = 0;
            this.scrollBottom = this.rows - 1;
          }
          this.cx = 0;
          this.cy = 0;
          break;
        }
        case "s":
          this.saved = {
            cx: this.cx,
            cy: this.cy,
            style: this._internedStyle,
          };
          break;
        case "u":
          this.cx = Math.min(this.cols - 1, this.saved.cx);
          this.cy = Math.min(this.rows - 1, this.saved.cy);
          this.style = cloneStyle(this.saved.style);
          this._internedStyle = internStyle(this.style);
          break;
        case "m":
          this._handleSgr(
            parts.length === 0
              ? [0]
              : parts.map((x) => Number.parseInt(x || "0", 10) || 0),
          );
          break;
        default:
          break;
      }
    }

    _setAltScreen(enable, saveCursor) {
      if (enable && !this.inAltScreen) {
        this.altGrid = this.grid;
        this.altState = {
          cx: this.cx,
          cy: this.cy,
          scrollTop: this.scrollTop,
          scrollBottom: this.scrollBottom,
          style: this._internedStyle,
        };
        this.grid = this._newGrid(this.cols, this.rows);
        this.cx = 0;
        this.cy = 0;
        this.scrollTop = 0;
        this.scrollBottom = this.rows - 1;
        this.inAltScreen = true;
        this._markAllRowsDirty();
      } else if (!enable && this.inAltScreen) {
        this.grid = this.altGrid || this._newGrid(this.cols, this.rows);
        this.altGrid = null;
        if (this.altState) {
          if (saveCursor) {
            this.cx = Math.min(this.cols - 1, this.altState.cx);
            this.cy = Math.min(this.rows - 1, this.altState.cy);
          }
          this.scrollTop = 0;
          this.scrollBottom = this.rows - 1;
          this.style = cloneStyle(this.altState.style);
          this._internedStyle = internStyle(this.style);
          this.altState = null;
        }
        this.inAltScreen = false;
        this._markAllRowsDirty();
      }
    }

    _handleSgr(codes) {
      for (let i = 0; i < codes.length; i += 1) {
        const c = codes[i];
        if (c === 0) {
          this.style = defaultStyle();
        } else if (c === 1) {
          this.style.bold = true;
        } else if (c === 2) {
          this.style.dim = true;
        } else if (c === 3) {
          this.style.italic = true;
        } else if (c === 4) {
          this.style.underline = true;
        } else if (c === 7) {
          this.style.inverse = true;
        } else if (c === 22) {
          this.style.bold = false;
          this.style.dim = false;
        } else if (c === 23) {
          this.style.italic = false;
        } else if (c === 24) {
          this.style.underline = false;
        } else if (c === 27) {
          this.style.inverse = false;
        } else if (c >= 30 && c <= 37) {
          this.style.fg = ANSI16[c - 30];
        } else if (c === 39) {
          this.style.fg = "";
        } else if (c >= 40 && c <= 47) {
          this.style.bg = ANSI16[c - 40];
        } else if (c === 49) {
          this.style.bg = "";
        } else if (c >= 90 && c <= 97) {
          this.style.fg = ANSI16[8 + (c - 90)];
        } else if (c >= 100 && c <= 107) {
          this.style.bg = ANSI16[8 + (c - 100)];
        } else if (c === 38 || c === 48) {
          const target = c === 38 ? "fg" : "bg";
          const mode = codes[i + 1];
          if (mode === 5 && i + 2 < codes.length) {
            this.style[target] = color256(codes[i + 2]);
            i += 2;
          } else if (mode === 2 && i + 4 < codes.length) {
            this.style[target] =
              `rgb(${codes[i + 2]},${codes[i + 3]},${codes[i + 4]})`;
            i += 4;
          }
        }
      }
      this._internedStyle = internStyle(this.style);
    }

    _nowMs() {
      return typeof globalThis.performance?.now === "function"
        ? globalThis.performance.now()
        : Date.now();
    }

    _cancelScheduledRender() {
      if (!this._rafId) return;
      if (this._rafIsTimeout) {
        clearTimeout(this._rafId);
      } else if (typeof globalThis.cancelAnimationFrame === "function") {
        globalThis.cancelAnimationFrame(this._rafId);
      }
      this._rafId = 0;
      this._rafIsTimeout = false;
    }

    _scheduleRender() {
      this._dirty = true;
      if (this._rafId) return;
      const hasRaf = typeof globalThis.requestAnimationFrame === "function";
      this._rafIsTimeout = !hasRaf;
      const raf = hasRaf
        ? globalThis.requestAnimationFrame.bind(globalThis)
        : (cb) => setTimeout(cb, 0);
      this._rafId = raf(() => {
        this._rafId = 0;
        this._rafIsTimeout = false;
        if (this._dirty) {
          this._dirty = false;
          this.renderNow();
        }
      });
    }

    flushImmediate(minIntervalMs = 12) {
      if (!this._dirty || this.syncDepth > 0) return false;
      const now = this._nowMs();
      if (this._lastRenderAt > 0 && now - this._lastRenderAt < minIntervalMs) {
        this._scheduleRender();
        return false;
      }
      this._cancelScheduledRender();
      this._dirty = false;
      this.renderNow();
      return true;
    }

    _populateRow(div, row, cursorCol) {
      const doc = this._doc();
      let lastNonBlank = row.length - 1;
      if (cursorCol < 0) {
        while (lastNonBlank >= 0) {
          const cell = row[lastNonBlank];
          if (
            cell.ch !== " " ||
            cell.style.bg ||
            cell.style.inverse ||
            cell.style.underline
          ) {
            break;
          }
          lastNonBlank -= 1;
        }
      } else {
        lastNonBlank = Math.max(lastNonBlank, cursorCol);
        while (lastNonBlank > cursorCol) {
          const cell = row[lastNonBlank];
          if (
            cell.ch !== " " ||
            cell.style.bg ||
            cell.style.inverse ||
            cell.style.underline
          ) {
            break;
          }
          lastNonBlank -= 1;
        }
      }
      if (lastNonBlank < 0) {
        div.textContent = " ";
        return div;
      }

      const frag = doc.createDocumentFragment();
      let runText = "";
      let runStyle = null;
      let runCursor = false;

      const flush = () => {
        if (!runText) return;
        const isPlain = !runCursor && runStyle === DEFAULT_STYLE;
        if (isPlain) {
          frag.appendChild(doc.createTextNode(runText));
        } else {
          const span = doc.createElement("span");
          let fg = runStyle.fg;
          let bg = runStyle.bg;
          if (runStyle.inverse || runCursor) {
            const tmp = fg || "#cdd6f4";
            fg = bg || "#0b0d14";
            bg = tmp;
          }
          if (fg) span.style.color = fg;
          if (bg) span.style.backgroundColor = bg;
          if (runStyle.bold) span.style.fontWeight = "700";
          if (runStyle.dim) span.style.opacity = "0.65";
          if (runStyle.italic) span.style.fontStyle = "italic";
          if (runStyle.underline) span.style.textDecoration = "underline";
          span.textContent = runText;
          frag.appendChild(span);
        }
        runText = "";
      };

      for (let c = 0; c <= lastNonBlank; c += 1) {
        const cell = row[c] || DEFAULT_BLANK_CELL;
        const isCursor = c === cursorCol;
        if (cell.style !== runStyle || isCursor !== runCursor) {
          flush();
          runStyle = cell.style;
          runCursor = isCursor;
        }
        runText += cell.ch;
      }
      flush();
      div.replaceChildren(frag);
      return div;
    }

    _ensureDom() {
      if (
        this._scrollbackEl &&
        this._scrollbackEl.parentNode === this.el &&
        this._viewportEl &&
        this._viewportEl.parentNode === this.el
      ) {
        return;
      }
      const doc = this._doc();
      this._scrollbackEl = doc.createElement("div");
      this._scrollbackEl.className = "vt-scrollback";
      this._viewportEl = doc.createElement("div");
      this._viewportEl.className = "vt-viewport";
      this.el.replaceChildren(this._scrollbackEl, this._viewportEl);

      this._pendingScrollback.length = 0;
      this._scrollbackReset = false;
      if (this.scrollback.length > 0) {
        const sbFrag = doc.createDocumentFragment();
        for (let i = 0; i < this.scrollback.length; i += 1) {
          const div = doc.createElement("div");
          div.className = "vt-row";
          this._populateRow(div, this.scrollback[i], -1);
          sbFrag.appendChild(div);
        }
        this._scrollbackEl.appendChild(sbFrag);
      }

      this._rowEls = [];
      for (let r = 0; r < this.rows; r += 1) {
        const div = doc.createElement("div");
        div.className = "vt-row";
        this._rowEls.push(div);
        this._viewportEl.appendChild(div);
      }
      this._markAllRowsDirty();
      this._prevCursorRow = -1;
      this._prevCursorCol = -1;
    }

    renderNow() {
      if (!this.el) return;
      this._lastRenderAt = this._nowMs();
      const doc = this._doc();

      // Measure scroll position BEFORE mutating DOM so we respect user scrollback.
      const scrollThreshold = 24;
      const wasAtBottom =
        this._forceScrollToBottom ||
        this.el.scrollHeight <= this.el.clientHeight ||
        this.el.scrollTop + this.el.clientHeight >=
          this.el.scrollHeight - scrollThreshold;

      this._ensureDom();

      // Sync scrollback container incrementally.
      if (this._scrollbackReset) {
        this._scrollbackEl.replaceChildren();
        this._scrollbackReset = false;
      }
      if (this._pendingScrollback.length > 0) {
        if (this._pendingScrollback.length >= this.maxScrollback) {
          this._scrollbackEl.replaceChildren();
        }
        const sbFrag = doc.createDocumentFragment();
        for (let i = 0; i < this._pendingScrollback.length; i += 1) {
          const div = doc.createElement("div");
          div.className = "vt-row";
          this._populateRow(div, this._pendingScrollback[i], -1);
          sbFrag.appendChild(div);
        }
        this._pendingScrollback.length = 0;
        this._scrollbackEl.appendChild(sbFrag);
        while (this._scrollbackEl.childNodes.length > this.maxScrollback) {
          this._scrollbackEl.removeChild(this._scrollbackEl.firstChild);
        }
      }
      this._scrollbackEl.hidden = this.inAltScreen;
      this._scrollbackEl.style.display = this.inAltScreen ? "none" : "";

      // Sync active row div count.
      while (this._rowEls.length < this.rows) {
        const div = doc.createElement("div");
        div.className = "vt-row";
        this._rowEls.push(div);
        this._viewportEl.appendChild(div);
        this._markRowDirty(this._rowEls.length - 1);
      }
      while (this._rowEls.length > this.rows) {
        const removed = this._rowEls.pop();
        if (removed && removed.parentNode === this._viewportEl) {
          this._viewportEl.removeChild(removed);
        }
      }

      // Mark old and new cursor rows dirty if cursor moved or visibility changed.
      const curRow = this.cursorVisible ? this.cy : -1;
      const curCol = this.cursorVisible ? this.cx : -1;
      if (
        curRow !== this._prevCursorRow ||
        curCol !== this._prevCursorCol ||
        this.cursorVisible !== this._prevCursorVisible
      ) {
        this._markRowDirty(this._prevCursorRow);
        this._markRowDirty(curRow);
      }

      // Re-render only dirty active rows in place.
      for (let r = 0; r < this.rows; r += 1) {
        if (!this._dirtyRows[r]) continue;
        this._dirtyRows[r] = 0;
        const cursorCol = this.cursorVisible && r === this.cy ? this.cx : -1;
        this._populateRow(this._rowEls[r], this.grid[r], cursorCol);
      }

      this._prevCursorRow = curRow;
      this._prevCursorCol = curCol;
      this._prevCursorVisible = this.cursorVisible;

      const exitedAlt = this._wasInAltScreen && !this.inAltScreen;
      this._wasInAltScreen = this.inAltScreen;
      this._forceScrollToBottom = false;

      if (this.inAltScreen) {
        this.el.scrollTop = 0;
      } else if (wasAtBottom || exitedAlt) {
        this.el.scrollTop = this.el.scrollHeight;
      }
    }
  }

  globalThis.VT100Terminal = VT100Terminal;
  if (typeof window !== "undefined") {
    window.VT100Terminal = VT100Terminal;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { VT100Terminal };
  }
})();
