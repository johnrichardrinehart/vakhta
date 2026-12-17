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
    constructor(containerEl, cols = 100, rows = 30, options = {}) {
      this.el = containerEl;
      this.cols = Math.max(20, cols);
      this.rows = Math.max(6, rows);
      this._onReply =
        typeof options?.onReply === "function" ? options.onReply : null;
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
      this.kittyFlagsStack = [0];
      this.modifyOtherKeys = 0;
      this.bracketedPaste = false;
      this.appCursorKeys = false;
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
      this._viewportInitialized = false;
      this._scrollbackHidden = false;
      // Mosh/rosh-style cell-overlay prediction state (ground-truth grid is never mutated).
      this._predEpoch = 1;
      this._confirmedEpoch = 0;
      this._predRow = -1;
      this._predCells = null;
      this._predCursor = null;
      this._predFlagTimer = 0;
      this._predExpireTimer = 0;
      this._predFlagThresholdMs = 250;
      this._predTimeoutMs = 700;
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
      if (this.scrollback.length === 0) return;
      this._forceScrollToBottom = true;
      if (this.el && !this.inAltScreen) {
        this.el.scrollTop = this.el.scrollHeight;
      }
    }

    reset() {
      this.clearPredictions(false);
      this._predEpoch = 1;
      this._confirmedEpoch = 0;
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
      this.kittyFlagsStack = [0];
      this.modifyOtherKeys = 0;
      this.bracketedPaste = false;
      this.appCursorKeys = false;
      this._markAllRowsDirty();
      this._scheduleRender();
    }

    resize(cols, rows) {
      const nc = Math.max(20, Math.min(240, Math.floor(cols)));
      const nr = Math.max(6, Math.min(100, Math.floor(rows)));
      if (nc === this.cols && nr === this.rows) return;
      this.clearPredictions(false);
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
      if (this.syncDepth === 0) {
        if (text.length > 0) this._cullPredictions();
        this._scheduleRender();
      }
    }

    get pendingPredictionCount() {
      let count = this._predCursor ? 1 : 0;
      if (this._predCells) {
        for (let i = 0; i < this._predCells.length; i += 1) {
          if (this._predCells[i].active) count += 1;
        }
      }
      return count;
    }

    _becomeTentative() {
      this._predEpoch += 1;
    }

    _ensurePredRow(rowIdx) {
      if (
        this._predRow === rowIdx &&
        this._predCells &&
        this._predCells.length === this.cols
      ) {
        return this._predCells;
      }
      if (this._predRow >= 0 && this._predRow !== rowIdx) {
        this.clearPredictions(false);
      }
      this._predRow = rowIdx;
      this._predCells = new Array(this.cols);
      for (let i = 0; i < this.cols; i += 1) {
        this._predCells[i] = {
          active: false,
          col: i,
          ch: " ",
          style: DEFAULT_STYLE,
          epoch: 0,
          origChars: [],
          at: 0,
        };
      }
      return this._predCells;
    }

    _pushOrigCell(dst, origCh) {
      if (!dst.active) {
        dst.origChars = [origCh];
        return;
      }
      if (!dst.origChars.includes(origCh)) dst.origChars.push(origCh);
      if (!dst.origChars.includes(dst.ch)) dst.origChars.push(dst.ch);
    }

    _resetOverlayCell(cell) {
      cell.active = false;
      cell.ch = " ";
      cell.style = DEFAULT_STYLE;
      cell.epoch = 0;
      cell.origChars.length = 0;
      cell.at = 0;
    }

    _clearPredictionTimers() {
      if (this._predFlagTimer) {
        clearTimeout(this._predFlagTimer);
        this._predFlagTimer = 0;
      }
      if (this._predExpireTimer) {
        clearTimeout(this._predExpireTimer);
        this._predExpireTimer = 0;
      }
    }

    _armPredictionTimers() {
      this._clearPredictionTimers();
      this._predFlagTimer = setTimeout(() => {
        this._predFlagTimer = 0;
        if (this.pendingPredictionCount > 0 && this._predRow >= 0) {
          this._markRowDirty(this._predRow);
          this._cancelScheduledRender();
          this._dirty = false;
          this.renderNow();
        }
      }, this._predFlagThresholdMs);
      this._predExpireTimer = setTimeout(() => {
        this._predExpireTimer = 0;
        if (this.pendingPredictionCount > 0) {
          this._becomeTentative();
          this.clearPredictions(true);
        }
      }, this._predTimeoutMs);
    }

    clearPredictions(shouldRender = true) {
      this._clearPredictionTimers();
      const oldRow = this._predRow;
      const hadAny = oldRow >= 0 || this._predCursor !== null;
      this._predRow = -1;
      this._predCells = null;
      this._predCursor = null;
      if (!hadAny) return;
      if (oldRow >= 0) this._markRowDirty(oldRow);
      if (shouldRender && this.syncDepth === 0) {
        this._cancelScheduledRender();
        this._dirty = false;
        this.renderNow();
      }
    }

    _displayCursor() {
      if (this._predCursor && this._predCursor.epoch <= this._confirmedEpoch) {
        return { row: this._predCursor.row, col: this._predCursor.col };
      }
      return { row: this.cy, col: this.cx };
    }

    _logicalCursor() {
      if (this._predCursor) {
        return { row: this._predCursor.row, col: this._predCursor.col };
      }
      return { row: this.cy, col: this.cx };
    }

    _editableRightBound(rowIdx, startCol) {
      const row = this.grid[rowIdx];
      if (!row) return startCol;
      const maxCol = Math.max(startCol, this.cols - 2);
      const borderRe = /[│┌┐└┘├┤╭╮╰╯]/;
      for (let c = startCol; c <= maxCol; c += 1) {
        const cell = row[c];
        if (!cell) break;
        if (borderRe.test(cell.ch)) return c - 1;
        if (cell.style.dim && cell.ch !== " ") return c - 1;
      }
      return maxCol;
    }

    _effectiveCell(rowIdx, col) {
      if (
        this._predRow === rowIdx &&
        this._predCells &&
        this._predCells[col]?.active
      ) {
        const p = this._predCells[col];
        return { ch: p.ch, style: p.style };
      }
      return this.grid[rowIdx]?.[col] || DEFAULT_BLANK_CELL;
    }

    _editableSegmentEnd(rowIdx, fromCol, rightBound) {
      let lastNonBlank = fromCol - 1;
      let runSpaces = 0;
      for (let c = fromCol; c <= rightBound; c += 1) {
        const cell = this._effectiveCell(rowIdx, c);
        if (cell.style.dim && cell.ch !== " ") break;
        if (cell.ch === " ") {
          runSpaces += 1;
          // Stop before a wide whitespace gap (e.g. before right-aligned
          // prompts or status hints) so editing left-side text never shifts
          // or collides with right-aligned terminal decorations.
          if (runSpaces >= 3) break;
        } else {
          runSpaces = 0;
          lastNonBlank = c;
        }
      }
      return lastNonBlank;
    }

    predictInput(data) {
      if (typeof data !== "string" || data.length === 0) return false;
      const isArrowLeft = data === "\x1b[D" || data === "\x1bOD";
      const isArrowRight = data === "\x1b[C" || data === "\x1bOC";
      const isBackspace = data === "\x7f" || data === "\x08";
      const isDelete = data === "\x1b[3~";
      const isPrintable =
        data.length === 1 &&
        data.charCodeAt(0) >= 0x20 &&
        data.charCodeAt(0) <= 0x7e;

      if (
        !isPrintable &&
        !isBackspace &&
        !isDelete &&
        !isArrowLeft &&
        !isArrowRight
      ) {
        this._becomeTentative();
        this.clearPredictions(true);
        return false;
      }

      if (this.inAltScreen || !this.cursorVisible || this.syncDepth > 0) {
        this._becomeTentative();
        return false;
      }

      const { row, col } = this._logicalCursor();
      if (row < 0 || row >= this.rows) {
        this._becomeTentative();
        this.clearPredictions(true);
        return false;
      }

      const epoch = this._predEpoch;
      const now = this._nowMs();
      const rightBound = this._editableRightBound(row, col);

      if (isArrowLeft) {
        if (col === 0) return false;
        this._ensurePredRow(row);
        this._predCursor = { row, col: col - 1, epoch, at: now };
        this._markRowDirty(row);
        this._armPredictionTimers();
        if (epoch <= this._confirmedEpoch) {
          this._cancelScheduledRender();
          this._dirty = false;
          this.renderNow();
          return true;
        }
        return false;
      }

      if (isArrowRight) {
        const lastContent = this._editableSegmentEnd(row, col, rightBound);
        const maxCursor = Math.min(rightBound, lastContent + 1);
        if (col >= maxCursor) return false;
        this._ensurePredRow(row);
        this._predCursor = { row, col: col + 1, epoch, at: now };
        this._markRowDirty(row);
        this._armPredictionTimers();
        if (epoch <= this._confirmedEpoch) {
          this._cancelScheduledRender();
          this._dirty = false;
          this.renderNow();
          return true;
        }
        return false;
      }

      if (isPrintable) {
        if (col >= rightBound) {
          this._becomeTentative();
          return false;
        }
        const cells = this._ensurePredRow(row);
        const lastContent = this._editableSegmentEnd(row, col, rightBound);
        if (lastContent >= rightBound) {
          // Shifting right would collide with right margin or box border.
          this._becomeTentative();
          return false;
        }

        // Mid-line insert: shift cells [col..lastContent] right by 1 (rosh overlay.rs).
        for (let i = lastContent + 1; i > col; i -= 1) {
          const prev = this._effectiveCell(row, i - 1);
          const dst = cells[i];
          const origCh = this.grid[row][i]?.ch ?? " ";
          this._pushOrigCell(dst, origCh);
          dst.active = true;
          dst.ch = prev.ch;
          dst.style = prev.style;
          dst.epoch = epoch;
          dst.at = now;
        }

        const style =
          col > 0 ? this._effectiveCell(row, col - 1).style : DEFAULT_STYLE;
        const target = cells[col];
        const origCh = this.grid[row][col]?.ch ?? " ";
        this._pushOrigCell(target, origCh);
        target.active = true;
        target.ch = data;
        target.style = style;
        target.epoch = epoch;
        target.at = now;

        this._predCursor = { row, col: col + 1, epoch, at: now };
        this._markRowDirty(row);
        this._armPredictionTimers();
        if (epoch <= this._confirmedEpoch) {
          this._cancelScheduledRender();
          this._dirty = false;
          this.renderNow();
          return true;
        }
        return false;
      }

      if (isDelete) {
        const lastContent = this._editableSegmentEnd(row, col, rightBound);
        if (lastContent < col) return false;
        const cells = this._ensurePredRow(row);
        for (let i = col; i <= lastContent; i += 1) {
          const next =
            i < lastContent
              ? this._effectiveCell(row, i + 1)
              : DEFAULT_BLANK_CELL;
          const dst = cells[i];
          const origCh = this.grid[row][i]?.ch ?? " ";
          this._pushOrigCell(dst, origCh);
          dst.active = true;
          dst.ch = next.ch;
          dst.style = next.style;
          dst.epoch = epoch;
          dst.at = now;
        }
        this._predCursor = { row, col, epoch, at: now };
        this._markRowDirty(row);
        this._armPredictionTimers();
        if (epoch <= this._confirmedEpoch) {
          this._cancelScheduledRender();
          this._dirty = false;
          this.renderNow();
          return true;
        }
        return false;
      }

      // Backspace (DEL 0x7f or BS 0x08): shift [col..lastContent] left by 1.
      if (col === 0) return false;
      const cells = this._ensurePredRow(row);
      const targetCol = col - 1;
      const lastContent = this._editableSegmentEnd(row, targetCol, rightBound);
      const shiftEnd = Math.max(targetCol, lastContent);
      for (let i = targetCol; i <= shiftEnd; i += 1) {
        const next =
          i < shiftEnd ? this._effectiveCell(row, i + 1) : DEFAULT_BLANK_CELL;
        const dst = cells[i];
        const origCh = this.grid[row][i]?.ch ?? " ";
        this._pushOrigCell(dst, origCh);
        dst.active = true;
        dst.ch = next.ch;
        dst.style = next.style;
        dst.epoch = epoch;
        dst.at = now;
      }

      this._predCursor = { row, col: targetCol, epoch, at: now };
      this._markRowDirty(row);
      this._armPredictionTimers();
      if (epoch <= this._confirmedEpoch) {
        this._cancelScheduledRender();
        this._dirty = false;
        this.renderNow();
        return true;
      }
      return false;
    }

    _killEpoch(epoch) {
      if (this._predCells) {
        for (let i = 0; i < this._predCells.length; i += 1) {
          const c = this._predCells[i];
          if (c.active && c.epoch >= epoch) {
            this._resetOverlayCell(c);
          }
        }
      }
      if (this._predCursor && this._predCursor.epoch >= epoch) {
        this._predCursor = null;
      }
      this._becomeTentative();
      if (this._predRow >= 0) this._markRowDirty(this._predRow);
    }

    _cullPredictions() {
      if (this.inAltScreen) {
        this._becomeTentative();
        this.clearPredictions(false);
        return;
      }
      if (this._predRow < 0 && !this._predCursor) return;

      // Wait for end-of-frame cursor restore when TUI brackets redraws with ?25l/?25h.
      if (!this.cursorVisible) return;

      if (this.cy !== this._predRow) {
        this._becomeTentative();
        this.clearPredictions(false);
        return;
      }

      const row = this.grid[this._predRow];
      if (!row || !this._predCells) {
        this.clearPredictions(false);
        return;
      }

      let activeCells = 0;
      for (let i = 0; i < this._predCells.length; i += 1) {
        const c = this._predCells[i];
        if (!c.active) continue;
        const actual = row[c.col];
        if (!actual) {
          this._resetOverlayCell(c);
          continue;
        }
        if (actual.ch === c.ch) {
          const isBlankOrOrig = c.ch === " " || c.origChars.includes(c.ch);
          if (!isBlankOrOrig && c.epoch > this._confirmedEpoch) {
            this._confirmedEpoch = c.epoch;
          }
          if (!isBlankOrOrig) {
            // Propagate authoritative guest renditions to remaining predicted cells to the right.
            for (let k = i + 1; k < this._predCells.length; k += 1) {
              const rightCell = this._predCells[k];
              if (rightCell.active && rightCell.ch !== " ") {
                rightCell.style = actual.style;
              }
            }
          }
          this._resetOverlayCell(c);
          continue;
        }
        // Contradiction only when guest overwrote this cell with a NEW unexpected character
        // (not merely still holding one of its pre-prediction original characters while in flight).
        if (!c.origChars.includes(actual.ch)) {
          if (c.epoch > this._confirmedEpoch) {
            this._killEpoch(c.epoch);
          } else {
            this._becomeTentative();
            this.clearPredictions(false);
            return;
          }
          continue;
        }
        activeCells += 1;
      }

      if (
        this._predCursor &&
        activeCells === 0 &&
        this.cy === this._predCursor.row &&
        this.cx === this._predCursor.col
      ) {
        this._predCursor = null;
      }

      if (activeCells === 0 && !this._predCursor) {
        this._predRow = -1;
        this._predCells = null;
        this._clearPredictionTimers();
      } else {
        this._markRowDirty(this._predRow);
      }
    }

    _buildRowWithPredictions(rowIdx) {
      const base = this.grid[rowIdx];
      if (rowIdx !== this._predRow || !this._predCells) {
        return base;
      }
      let hasVisible = false;
      for (let i = 0; i < this._predCells.length; i += 1) {
        const p = this._predCells[i];
        if (p.active && p.epoch <= this._confirmedEpoch) {
          hasVisible = true;
          break;
        }
      }
      if (!hasVisible) return base;

      const now = this._nowMs();
      const copy = base.slice();
      for (let i = 0; i < this._predCells.length; i += 1) {
        const p = this._predCells[i];
        if (!p.active || p.epoch > this._confirmedEpoch) continue;
        const slowStall = now - p.at >= this._predFlagThresholdMs;
        let style = p.style;
        if (slowStall && p.ch !== " " && !style.underline) {
          style = internStyle({
            fg: style.fg,
            bg: style.bg,
            bold: style.bold,
            dim: style.dim,
            italic: style.italic,
            underline: true,
            inverse: style.inverse,
          });
        }
        copy[p.col] =
          p.ch === " " && isDefaultStyle(style)
            ? DEFAULT_BLANK_CELL
            : { ch: p.ch, style };
      }
      return copy;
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

    get kittyKeyboardFlags() {
      return this.kittyFlagsStack[this.kittyFlagsStack.length - 1] || 0;
    }

    _emitReply(seq) {
      if (this._onReply && seq) {
        try {
          this._onReply(seq);
        } catch (_) {}
      }
    }

    _handleCsi(rawParams, cmd) {
      const prefixMatch = rawParams.match(/^([?>=<])/);
      const prefix = prefixMatch ? prefixMatch[1] : "";
      const cleaned = prefix ? rawParams.slice(1) : rawParams;
      const parts = cleaned === "" ? [] : cleaned.split(";");
      const p = (idx, def = 0) => {
        const v = Number.parseInt(parts[idx] ?? "", 10);
        return Number.isNaN(v) ? def : v;
      };

      if (prefix === "?") {
        if (cmd === "h" || cmd === "l") {
          const enable = cmd === "h";
          for (const part of parts) {
            const mode = Number.parseInt(part, 10);
            if (mode === 1) {
              this.appCursorKeys = enable;
            } else if (mode === 25) {
              this.cursorVisible = enable;
            } else if (mode === 1049 || mode === 1047 || mode === 47) {
              this._setAltScreen(enable, mode === 1049);
            } else if (mode === 2004) {
              this.bracketedPaste = enable;
            } else if (mode === 2026) {
              this.syncDepth = enable
                ? this.syncDepth + 1
                : Math.max(0, this.syncDepth - 1);
              if (this.syncDepth === 0) this._scheduleRender();
            }
          }
        } else if (cmd === "u" && cleaned === "") {
          // Kitty keyboard protocol progressive enhancement query (CSI ? u).
          this._emitReply(`\x1b[?${this.kittyKeyboardFlags}u`);
        }
        return;
      }

      if (prefix === ">") {
        if (cmd === "u") {
          // Kitty keyboard protocol push flags (CSI > flags u).
          const flags = p(0, 0) & 0x1f;
          if (this.kittyFlagsStack.length >= 16) {
            this.kittyFlagsStack.shift();
          }
          this.kittyFlagsStack.push(flags);
        } else if (cmd === "m" && p(0, -1) === 4) {
          // xterm modifyOtherKeys (CSI > 4 ; m).
          this.modifyOtherKeys = parts.length >= 2 ? p(1, 0) : 0;
        }
        return;
      }

      if (prefix === "<") {
        if (cmd === "u") {
          // Kitty keyboard protocol pop entries (CSI < count u).
          const count = Math.max(1, p(0, 1));
          for (
            let k = 0;
            k < count && this.kittyFlagsStack.length > 1;
            k += 1
          ) {
            this.kittyFlagsStack.pop();
          }
        }
        return;
      }

      if (prefix === "=") {
        if (cmd === "u") {
          // Kitty keyboard protocol set/update flags (CSI = flags ; mode u).
          const flags = p(0, 0) & 0x1f;
          const mode = parts.length >= 2 ? p(1, 1) : 1;
          const idx = this.kittyFlagsStack.length - 1;
          const cur = this.kittyFlagsStack[idx] || 0;
          if (mode === 1) this.kittyFlagsStack[idx] = flags;
          else if (mode === 2) this.kittyFlagsStack[idx] = cur | flags;
          else if (mode === 3) this.kittyFlagsStack[idx] = cur & ~flags;
        }
        return;
      }

      if (cmd === "c" && (parts.length === 0 || p(0, 0) === 0)) {
        // Primary Device Attributes (DA1) query.
        this._emitReply("\x1b[?62;22c");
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

      const altChanged = this._wasInAltScreen !== this.inAltScreen;
      const rowCountChanged = this._rowEls.length !== this.rows;
      const needsScrollSync =
        !this._viewportInitialized ||
        this._forceScrollToBottom ||
        this._scrollbackReset ||
        this._pendingScrollback.length > 0 ||
        rowCountChanged ||
        altChanged;

      // Measure scroll position only when viewport/scrollback geometry may change
      // so single-line keystroke updates avoid forced synchronous layout reflows.
      let wasAtBottom = false;
      if (needsScrollSync) {
        const scrollThreshold = 24;
        wasAtBottom =
          this._forceScrollToBottom ||
          this.el.scrollHeight <= this.el.clientHeight ||
          this.el.scrollTop + this.el.clientHeight >=
            this.el.scrollHeight - scrollThreshold;
      }

      this._ensureDom();
      this._viewportInitialized = true;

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
      if (this._scrollbackHidden !== this.inAltScreen) {
        this._scrollbackHidden = this.inAltScreen;
        this._scrollbackEl.hidden = this.inAltScreen;
        this._scrollbackEl.style.display = this.inAltScreen ? "none" : "";
      }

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
      const dispCursor = this._displayCursor();
      const curRow = this.cursorVisible ? dispCursor.row : -1;
      const curCol = this.cursorVisible ? dispCursor.col : -1;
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
        const cursorCol = this.cursorVisible && r === curRow ? curCol : -1;
        this._populateRow(
          this._rowEls[r],
          this._buildRowWithPredictions(r),
          cursorCol,
        );
      }

      this._prevCursorRow = curRow;
      this._prevCursorCol = curCol;
      this._prevCursorVisible = this.cursorVisible;

      const exitedAlt = this._wasInAltScreen && !this.inAltScreen;
      this._wasInAltScreen = this.inAltScreen;
      this._forceScrollToBottom = false;

      if (needsScrollSync) {
        if (this.inAltScreen) {
          this.el.scrollTop = 0;
        } else if (wasAtBottom || exitedAlt) {
          this.el.scrollTop = this.el.scrollHeight;
        }
      }
    }
  }

  function encodeTerminalKey(ev, modes = {}) {
    if (!ev || typeof ev.key !== "string") return null;
    const shift = Boolean(ev.shiftKey);
    const alt = Boolean(ev.altKey || modes.altArmed);
    const ctrl = Boolean(ev.ctrlKey || modes.ctrlArmed);
    const meta = Boolean(ev.metaKey);
    const kittyFlags = Number(modes.kittyKeyboardFlags || 0);
    const modifyOtherKeys = Number(modes.modifyOtherKeys || 0);
    const appCursorKeys = Boolean(modes.appCursorKeys);
    const mod = 1 + (shift ? 1 : 0) + (alt ? 2 : 0) + (ctrl ? 4 : 0);

    if (ev.key === "Enter") {
      if (mod === 1) return "\r";
      if (alt && !ctrl && !shift) return "\x1b\r";
      if (kittyFlags > 0) return `\x1b[13;${mod}u`;
      if (modifyOtherKeys >= 1) return `\x1b[27;${mod};13~`;
      return "\r";
    }

    if (ev.key === "Tab") {
      if (shift && !ctrl && !alt) return "\x1b[Z";
      if (mod === 1) return "\t";
      if (alt && !ctrl && !shift) return "\x1b\t";
      if (kittyFlags > 0) return `\x1b[9;${mod}u`;
      if (modifyOtherKeys >= 1) return `\x1b[27;${mod};9~`;
      return "\t";
    }

    if (ev.key === "Backspace") {
      if (mod === 1) return "\x7f";
      if (alt && !ctrl && !shift) return "\x1b\x7f";
      if (kittyFlags > 0) return `\x1b[127;${mod}u`;
      if (modifyOtherKeys >= 1) return `\x1b[27;${mod};127~`;
      if (ctrl && !alt && !shift) return "\x08";
      return "\x7f";
    }

    if (ev.key === "Escape") {
      if (mod === 1) return "\x1b";
      if (kittyFlags > 0) return `\x1b[27;${mod}u`;
      return "\x1b";
    }

    const cursorFinals = {
      ArrowUp: "A",
      ArrowDown: "B",
      ArrowRight: "C",
      ArrowLeft: "D",
      Home: "H",
      End: "F",
    };
    if (cursorFinals[ev.key]) {
      const fin = cursorFinals[ev.key];
      if (mod > 1) return `\x1b[1;${mod}${fin}`;
      if (appCursorKeys && ev.key.startsWith("Arrow")) return `\x1bO${fin}`;
      return `\x1b[${fin}`;
    }

    const tildeCodes = {
      Insert: 2,
      Delete: 3,
      PageUp: 5,
      PageDown: 6,
    };
    if (tildeCodes[ev.key]) {
      const codeNum = tildeCodes[ev.key];
      return mod > 1 ? `\x1b[${codeNum};${mod}~` : `\x1b[${codeNum}~`;
    }

    if (ctrl && !meta && ev.key.length === 1) {
      const upper = ev.key.toUpperCase();
      const upperCode = upper.charCodeAt(0);
      if (shift && kittyFlags > 0 && upperCode >= 65 && upperCode <= 90) {
        const lowerCode = upper.toLowerCase().charCodeAt(0);
        return `\x1b[${lowerCode};${mod}u`;
      }
      if (upperCode >= 64 && upperCode <= 95) {
        let out = String.fromCharCode(upperCode - 64);
        if (alt) out = `\x1b${out}`;
        return out;
      }
      if (ev.key === " ") return alt ? "\x1b\x00" : "\x00";
      if (ev.key === "/") return alt ? "\x1b\x1f" : "\x1f";
    }

    if (ev.key.length === 1 && !ctrl && !meta) {
      return alt ? `\x1b${ev.key}` : ev.key;
    }

    return null;
  }

  VT100Terminal.encodeKey = encodeTerminalKey;

  globalThis.VT100Terminal = VT100Terminal;
  globalThis.encodeTerminalKey = encodeTerminalKey;
  if (typeof window !== "undefined") {
    window.VT100Terminal = VT100Terminal;
    window.encodeTerminalKey = encodeTerminalKey;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { VT100Terminal, encodeTerminalKey };
  }
})();
