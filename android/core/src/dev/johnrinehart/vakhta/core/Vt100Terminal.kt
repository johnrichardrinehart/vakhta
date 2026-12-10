package dev.johnrinehart.vakhta.core

/**
 * Zero-dependency VT100/ANSI screen-grid terminal engine supporting 2D cursor positioning,
 * alternate screen (`?1049h/l`), scroll regions (`CSI r`), SGR 16/256/24-bit colors, synchronized
 * output (`?2026h/l`), application cursor keys (`?1h/l`), bracketed paste (`?2004h/l`), wide
 * Unicode glyphs, and resize.
 */
class Vt100Terminal(
    initialCols: Int = 80,
    initialRows: Int = 24,
    private val maxScrollback: Int = 1000,
    private val onReply: ((String) -> Unit)? = null,
) {
    data class CellStyle(
        val fg: Int = COLOR_DEFAULT,
        val bg: Int = COLOR_DEFAULT,
        val flags: Int = 0,
    ) {
        val bold: Boolean
            get() = (flags and FLAG_BOLD) != 0

        val dim: Boolean
            get() = (flags and FLAG_DIM) != 0

        val italic: Boolean
            get() = (flags and FLAG_ITALIC) != 0

        val underline: Boolean
            get() = (flags and FLAG_UNDERLINE) != 0

        val inverse: Boolean
            get() = (flags and FLAG_INVERSE) != 0

        val strike: Boolean
            get() = (flags and FLAG_STRIKE) != 0
    }

    data class Cell(
        val text: String = " ",
        val style: CellStyle = DEFAULT_STYLE,
        val width: Int = 1,
        val continuation: Boolean = false,
    )

    data class RenderSnapshot(
        val cols: Int,
        val rows: Int,
        val scrollback: List<Array<Cell>>,
        val grid: List<Array<Cell>>,
        val cursorX: Int,
        val cursorY: Int,
        val cursorVisible: Boolean,
        val inAltScreen: Boolean,
    )

    private val lock = Any()

    var cols: Int = initialCols.coerceIn(20, 240)
        private set

    var rows: Int = initialRows.coerceIn(6, 120)
        private set

    private val scrollback = ArrayDeque<Array<Cell>>()
    private var grid: MutableList<Array<Cell>> = newGrid(cols, rows)
    private var savedMainGrid: MutableList<Array<Cell>>? = null
    private var savedAltState: SavedScreenState? = null

    var inAltScreen: Boolean = false
        private set

    var cursorX: Int = 0
        private set

    var cursorY: Int = 0
        private set

    var cursorVisible: Boolean = true
        private set

    var applicationCursorKeys: Boolean = false
        private set

    var bracketedPasteMode: Boolean = false
        private set

    private var autoWrap: Boolean = true
    private var scrollTop: Int = 0
    private var scrollBottom: Int = rows - 1
    private var style: CellStyle = DEFAULT_STYLE
    private var savedCursor = SavedCursor(0, 0, DEFAULT_STYLE)
    private var syncDepth: Int = 0
    private var pendingWrap: Boolean = false

    private enum class ParseState {
        TEXT,
        ESC,
        CSI,
        OSC,
        OSC_ESC,
        ST,
        CHARSET,
    }

    private var parseState = ParseState.TEXT
    private val escBuf = StringBuilder()
    private var dirtyListener: (() -> Unit)? = null

    private data class SavedCursor(val cx: Int, val cy: Int, val style: CellStyle)

    private data class SavedScreenState(
        val cx: Int,
        val cy: Int,
        val scrollTop: Int,
        val scrollBottom: Int,
        val style: CellStyle,
    )

    fun setDirtyListener(listener: (() -> Unit)?) {
        synchronized(lock) { dirtyListener = listener }
    }

    fun reset() {
        val notify: (() -> Unit)?
        synchronized(lock) {
            scrollback.clear()
            inAltScreen = false
            savedMainGrid = null
            savedAltState = null
            grid = newGrid(cols, rows)
            cursorX = 0
            cursorY = 0
            scrollTop = 0
            scrollBottom = rows - 1
            style = DEFAULT_STYLE
            cursorVisible = true
            applicationCursorKeys = false
            bracketedPasteMode = false
            autoWrap = true
            syncDepth = 0
            pendingWrap = false
            parseState = ParseState.TEXT
            escBuf.setLength(0)
            notify = dirtyListener
        }
        notify?.invoke()
    }

    fun resize(newCols: Int, newRows: Int): Boolean {
        val nc = newCols.coerceIn(20, 240)
        val nr = newRows.coerceIn(6, 120)
        val notify: (() -> Unit)?
        synchronized(lock) {
            if (nc == cols && nr == rows) return false
            grid = resizeGrid(grid, nc, nr)
            savedMainGrid = savedMainGrid?.let { resizeGrid(it, nc, nr) }
            cols = nc
            rows = nr
            scrollTop = 0
            scrollBottom = nr - 1
            cursorX = cursorX.coerceIn(0, nc - 1)
            cursorY = cursorY.coerceIn(0, nr - 1)
            pendingWrap = false
            notify = dirtyListener
        }
        notify?.invoke()
        return true
    }

    fun write(text: String) {
        val replies = ArrayList<String>(2)
        val shouldNotify: Boolean
        val notify: (() -> Unit)?
        synchronized(lock) {
            var i = 0
            while (i < text.length) {
                val ch = text[i]
                val code = ch.code
                when (parseState) {
                    ParseState.TEXT -> {
                        when (code) {
                            0x1B -> {
                                parseState = ParseState.ESC
                                escBuf.setLength(0)
                            }
                            0x0D -> {
                                cursorX = 0
                                pendingWrap = false
                            }
                            0x0A,
                            0x0B,
                            0x0C -> lineFeed()
                            0x08 -> {
                                pendingWrap = false
                                if (cursorX > 0) cursorX--
                            }
                            0x09 -> {
                                pendingWrap = false
                                cursorX = (((cursorX / 8) + 1) * 8).coerceAtMost(cols - 1)
                            }
                            0x07,
                            0x00,
                            0x0E,
                            0x0F -> Unit
                            else -> {
                                if (code >= 0x20) {
                                    val cp: Int
                                    val glyph: String
                                    if (
                                        Character.isHighSurrogate(ch) &&
                                            i + 1 < text.length &&
                                            Character.isLowSurrogate(text[i + 1])
                                    ) {
                                        cp = Character.toCodePoint(ch, text[i + 1])
                                        glyph = text.substring(i, i + 2)
                                        i++
                                    } else {
                                        cp = code
                                        glyph = ch.toString()
                                    }
                                    putCodePoint(cp, glyph)
                                }
                            }
                        }
                    }
                    ParseState.ESC -> {
                        when (ch) {
                            '[' -> {
                                parseState = ParseState.CSI
                                escBuf.setLength(0)
                            }
                            ']' -> {
                                parseState = ParseState.OSC
                                escBuf.setLength(0)
                            }
                            'P',
                            '_',
                            '^' -> {
                                parseState = ParseState.ST
                                escBuf.setLength(0)
                            }
                            '(',
                            ')',
                            '*',
                            '+' -> parseState = ParseState.CHARSET
                            '7' -> {
                                savedCursor = SavedCursor(cursorX, cursorY, style)
                                parseState = ParseState.TEXT
                            }
                            '8' -> {
                                cursorX = savedCursor.cx.coerceIn(0, cols - 1)
                                cursorY = savedCursor.cy.coerceIn(0, rows - 1)
                                style = savedCursor.style
                                pendingWrap = false
                                parseState = ParseState.TEXT
                            }
                            'M' -> {
                                reverseIndex()
                                parseState = ParseState.TEXT
                            }
                            'D' -> {
                                lineFeed()
                                parseState = ParseState.TEXT
                            }
                            'E' -> {
                                cursorX = 0
                                lineFeed()
                                parseState = ParseState.TEXT
                            }
                            'c' -> {
                                resetLocked()
                                parseState = ParseState.TEXT
                            }
                            else -> parseState = ParseState.TEXT
                        }
                    }
                    ParseState.CHARSET -> parseState = ParseState.TEXT
                    ParseState.OSC,
                    ParseState.ST -> {
                        if (code == 0x07) {
                            parseState = ParseState.TEXT
                        } else if (code == 0x1B) {
                            parseState = ParseState.OSC_ESC
                        }
                    }
                    ParseState.OSC_ESC -> {
                        parseState = if (ch == '\\') ParseState.TEXT else ParseState.OSC
                    }
                    ParseState.CSI -> {
                        if (code in 0x40..0x7E) {
                            handleCsi(escBuf.toString(), ch, replies)
                            parseState = ParseState.TEXT
                        } else {
                            escBuf.append(ch)
                            if (escBuf.length > 160) {
                                parseState = ParseState.TEXT
                            }
                        }
                    }
                }
                i++
            }
            shouldNotify = syncDepth == 0
            notify = dirtyListener
        }
        for (reply in replies) {
            onReply?.invoke(reply)
        }
        if (shouldNotify) {
            notify?.invoke()
        }
    }

    fun scrollbackLineCount(): Int =
        synchronized(lock) { if (inAltScreen) 0 else scrollback.size }

    fun snapshot(): RenderSnapshot =
        synchronized(lock) {
            val sbCopy = if (inAltScreen) emptyList() else scrollback.map { it.copyOf() }
            val gridCopy = grid.map { it.copyOf() }
            RenderSnapshot(
                cols = cols,
                rows = rows,
                scrollback = sbCopy,
                grid = gridCopy,
                cursorX = cursorX,
                cursorY = cursorY,
                cursorVisible = cursorVisible,
                inAltScreen = inAltScreen,
            )
        }

    fun dumpPlainText(includeScrollback: Boolean = true): String =
        synchronized(lock) {
            val out = StringBuilder()
            val allRows = ArrayList<Array<Cell>>()
            if (includeScrollback && !inAltScreen) {
                allRows.addAll(scrollback)
            }
            allRows.addAll(grid)
            for (r in allRows.indices) {
                if (r > 0) out.append('\n')
                val row = allRows[r]
                var last = row.size - 1
                while (last >= 0 && !row[last].continuation && row[last].text == " ") {
                    last--
                }
                for (c in 0..last) {
                    if (!row[c].continuation) {
                        out.append(row[c].text)
                    }
                }
            }
            out.toString()
        }

    private fun resetLocked() {
        scrollback.clear()
        inAltScreen = false
        savedMainGrid = null
        savedAltState = null
        grid = newGrid(cols, rows)
        cursorX = 0
        cursorY = 0
        scrollTop = 0
        scrollBottom = rows - 1
        style = DEFAULT_STYLE
        cursorVisible = true
        applicationCursorKeys = false
        bracketedPasteMode = false
        autoWrap = true
        syncDepth = 0
        pendingWrap = false
    }

    private fun putCodePoint(cp: Int, glyph: String) {
        if (isZeroWidth(cp)) {
            val targetCol = if (pendingWrap) cols - 1 else (cursorX - 1).coerceAtLeast(0)
            val prev = grid[cursorY][targetCol]
            if (!prev.continuation) {
                grid[cursorY][targetCol] = prev.copy(text = prev.text + glyph)
            }
            return
        }
        val charWidth = if (isWideChar(cp)) 2 else 1
        if (pendingWrap) {
            if (autoWrap) {
                cursorX = 0
                lineFeed()
            } else {
                pendingWrap = false
            }
        }
        if (charWidth == 2 && cursorX == cols - 1) {
            grid[cursorY][cursorX] = blankCell(style)
            if (autoWrap) {
                cursorX = 0
                lineFeed()
            } else {
                return
            }
        }

        val row = grid[cursorY]
        // Clear orphaned half of an overwritten wide glyph.
        if (row[cursorX].continuation && cursorX > 0) {
            row[cursorX - 1] = blankCell(style)
        }
        if (row[cursorX].width == 2 && cursorX + 1 < cols) {
            row[cursorX + 1] = blankCell(style)
        }

        row[cursorX] = Cell(text = glyph, style = style, width = charWidth, continuation = false)
        if (charWidth == 2 && cursorX + 1 < cols) {
            if (row[cursorX + 1].width == 2 && cursorX + 2 < cols) {
                row[cursorX + 2] = blankCell(style)
            }
            row[cursorX + 1] = Cell(text = "", style = style, width = 0, continuation = true)
        }

        if (cursorX + charWidth >= cols) {
            if (autoWrap) {
                cursorX = cols - 1
                pendingWrap = true
            } else {
                cursorX = cols - 1
            }
        } else {
            cursorX += charWidth
        }
    }

    private fun lineFeed() {
        pendingWrap = false
        if (cursorY == scrollBottom) {
            scrollUp(1)
        } else if (cursorY < rows - 1) {
            cursorY++
        }
    }

    private fun reverseIndex() {
        pendingWrap = false
        if (cursorY == scrollTop) {
            scrollDown(1)
        } else if (cursorY > 0) {
            cursorY--
        }
    }

    private fun scrollUp(count: Int) {
        val n = count.coerceAtLeast(1)
        for (k in 0 until n) {
            val removed = grid.removeAt(scrollTop)
            if (!inAltScreen && scrollTop == 0) {
                scrollback.addLast(removed)
                while (scrollback.size > maxScrollback) {
                    scrollback.removeFirst()
                }
            }
            grid.add(scrollBottom, makeRow(cols, DEFAULT_STYLE))
        }
    }

    private fun scrollDown(count: Int) {
        val n = count.coerceAtLeast(1)
        for (k in 0 until n) {
            grid.removeAt(scrollBottom)
            grid.add(scrollTop, makeRow(cols, DEFAULT_STYLE))
        }
    }

    private fun handleCsi(rawParams: String, cmd: Char, replies: MutableList<String>) {
        val isPrivate = rawParams.startsWith("?")
        val cleaned =
            if (rawParams.isNotEmpty() && rawParams[0] in charArrayOf('?', '>', '=', '<')) {
                rawParams.substring(1)
            } else {
                rawParams
            }
        val parts = if (cleaned.isEmpty()) emptyList() else cleaned.split(';')
        fun param(idx: Int, def: Int = 0): Int = parts.getOrNull(idx)?.toIntOrNull() ?: def

        if (isPrivate) {
            if (cmd == 'h' || cmd == 'l') {
                val enable = cmd == 'h'
                for (part in parts) {
                    when (part.toIntOrNull()) {
                        1 -> applicationCursorKeys = enable
                        7 -> autoWrap = enable
                        25 -> cursorVisible = enable
                        47,
                        1047,
                        1049 -> setAltScreen(enable, saveCursor = part == "1049")
                        2004 -> bracketedPasteMode = enable
                        2026 -> {
                            syncDepth =
                                if (enable) syncDepth + 1 else (syncDepth - 1).coerceAtLeast(0)
                        }
                    }
                }
            }
            return
        }

        pendingWrap = false
        when (cmd) {
            'A' -> cursorY = (cursorY - param(0, 1).coerceAtLeast(1)).coerceAtLeast(scrollTop)
            'B' -> cursorY = (cursorY + param(0, 1).coerceAtLeast(1)).coerceAtMost(scrollBottom)
            'C' -> cursorX = (cursorX + param(0, 1).coerceAtLeast(1)).coerceAtMost(cols - 1)
            'D' -> cursorX = (cursorX - param(0, 1).coerceAtLeast(1)).coerceAtLeast(0)
            'E' -> {
                cursorX = 0
                cursorY = (cursorY + param(0, 1).coerceAtLeast(1)).coerceAtMost(scrollBottom)
            }
            'F' -> {
                cursorX = 0
                cursorY = (cursorY - param(0, 1).coerceAtLeast(1)).coerceAtLeast(scrollTop)
            }
            'G' -> cursorX = (param(0, 1) - 1).coerceIn(0, cols - 1)
            'd' -> cursorY = (param(0, 1) - 1).coerceIn(0, rows - 1)
            'H',
            'f' -> {
                cursorY = (param(0, 1) - 1).coerceIn(0, rows - 1)
                cursorX = (param(1, 1) - 1).coerceIn(0, cols - 1)
            }
            'J' -> {
                when (param(0, 0)) {
                    0 -> {
                        for (c in cursorX until cols) grid[cursorY][c] = blankCell(style)
                        for (r in cursorY + 1 until rows) grid[r] = makeRow(cols, style)
                    }
                    1 -> {
                        for (r in 0 until cursorY) grid[r] = makeRow(cols, style)
                        for (c in 0..cursorX) grid[cursorY][c] = blankCell(style)
                    }
                    2,
                    3 -> {
                        grid = newGrid(cols, rows)
                        if (param(0, 0) == 3 && !inAltScreen) {
                            scrollback.clear()
                        }
                    }
                }
            }
            'K' -> {
                when (param(0, 0)) {
                    0 -> for (c in cursorX until cols) grid[cursorY][c] = blankCell(style)
                    1 -> for (c in 0..cursorX) grid[cursorY][c] = blankCell(style)
                    2 -> grid[cursorY] = makeRow(cols, style)
                }
            }
            'L' -> {
                val n = param(0, 1).coerceAtLeast(1)
                if (cursorY in scrollTop..scrollBottom) {
                    repeat(n) {
                        grid.removeAt(scrollBottom)
                        grid.add(cursorY, makeRow(cols, style))
                    }
                }
            }
            'M' -> {
                val n = param(0, 1).coerceAtLeast(1)
                if (cursorY in scrollTop..scrollBottom) {
                    repeat(n) {
                        grid.removeAt(cursorY)
                        grid.add(scrollBottom, makeRow(cols, style))
                    }
                }
            }
            'P' -> {
                val n = param(0, 1).coerceAtLeast(1).coerceAtMost(cols - cursorX)
                val row = grid[cursorY]
                for (c in cursorX until cols - n) {
                    row[c] = row[c + n]
                }
                for (c in cols - n until cols) {
                    row[c] = blankCell(style)
                }
            }
            '@' -> {
                val n = param(0, 1).coerceAtLeast(1).coerceAtMost(cols - cursorX)
                val row = grid[cursorY]
                for (c in cols - 1 downTo cursorX + n) {
                    row[c] = row[c - n]
                }
                for (c in cursorX until cursorX + n) {
                    row[c] = blankCell(style)
                }
            }
            'X' -> {
                val n = param(0, 1).coerceAtLeast(1)
                val end = (cursorX + n).coerceAtMost(cols)
                for (c in cursorX until end) {
                    grid[cursorY][c] = blankCell(style)
                }
            }
            'S' -> scrollUp(param(0, 1).coerceAtLeast(1))
            'T' -> scrollDown(param(0, 1).coerceAtLeast(1))
            'r' -> {
                val top = (param(0, 1) - 1).coerceAtLeast(0)
                val bot =
                    ((if (parts.size >= 2) param(1, rows) else rows) - 1).coerceAtMost(rows - 1)
                if (top < bot) {
                    scrollTop = top
                    scrollBottom = bot
                } else {
                    scrollTop = 0
                    scrollBottom = rows - 1
                }
                cursorX = 0
                cursorY = 0
            }
            's' -> savedCursor = SavedCursor(cursorX, cursorY, style)
            'u' -> {
                cursorX = savedCursor.cx.coerceIn(0, cols - 1)
                cursorY = savedCursor.cy.coerceIn(0, rows - 1)
                style = savedCursor.style
            }
            'm' -> handleSgr(parts)
            'n' -> {
                if (param(0, 0) == 6) {
                    replies.add("\u001B[${cursorY + 1};${cursorX + 1}R")
                } else if (param(0, 0) == 5) {
                    replies.add("\u001B[0n")
                }
            }
            'c' -> {
                if (rawParams.isEmpty() || rawParams == "0") {
                    replies.add("\u001B[?1;2c")
                }
            }
        }
    }

    private fun setAltScreen(enable: Boolean, saveCursor: Boolean) {
        if (enable && !inAltScreen) {
            savedMainGrid = grid
            savedAltState = SavedScreenState(cursorX, cursorY, scrollTop, scrollBottom, style)
            grid = newGrid(cols, rows)
            cursorX = 0
            cursorY = 0
            scrollTop = 0
            scrollBottom = rows - 1
            inAltScreen = true
        } else if (!enable && inAltScreen) {
            grid = savedMainGrid ?: newGrid(cols, rows)
            savedMainGrid = null
            savedAltState?.let { st ->
                if (saveCursor) {
                    cursorX = st.cx.coerceIn(0, cols - 1)
                    cursorY = st.cy.coerceIn(0, rows - 1)
                }
                scrollTop = 0
                scrollBottom = rows - 1
                style = st.style
            }
            savedAltState = null
            inAltScreen = false
        }
    }

    private fun handleSgr(rawParts: List<String>) {
        if (rawParts.isEmpty()) {
            style = DEFAULT_STYLE
            return
        }
        var fg = style.fg
        var bg = style.bg
        var flags = style.flags

        var i = 0
        while (i < rawParts.size) {
            val token = rawParts[i]
            // Support colon-separated extended SGR forms like 38:2::r:g:b or 38:5:n.
            if (token.contains(':')) {
                val sub = token.split(':').map { it.toIntOrNull() ?: 0 }
                val head = sub.getOrNull(0) ?: 0
                if (head == 38 || head == 48) {
                    val mode = sub.getOrNull(1) ?: 0
                    val color =
                        when {
                            mode == 5 && sub.size >= 3 -> color256(sub[2])
                            mode == 2 && sub.size >= 6 -> rgb(sub[3], sub[4], sub[5])
                            mode == 2 && sub.size >= 5 -> rgb(sub[2], sub[3], sub[4])
                            else -> COLOR_DEFAULT
                        }
                    if (color != COLOR_DEFAULT) {
                        if (head == 38) fg = color else bg = color
                    }
                }
                i++
                continue
            }
            when (val c = token.toIntOrNull() ?: 0) {
                0 -> {
                    fg = COLOR_DEFAULT
                    bg = COLOR_DEFAULT
                    flags = 0
                }
                1 -> flags = flags or FLAG_BOLD
                2 -> flags = flags or FLAG_DIM
                3 -> flags = flags or FLAG_ITALIC
                4 -> flags = flags or FLAG_UNDERLINE
                7 -> flags = flags or FLAG_INVERSE
                9 -> flags = flags or FLAG_STRIKE
                22 -> flags = flags and (FLAG_BOLD or FLAG_DIM).inv()
                23 -> flags = flags and FLAG_ITALIC.inv()
                24 -> flags = flags and FLAG_UNDERLINE.inv()
                27 -> flags = flags and FLAG_INVERSE.inv()
                29 -> flags = flags and FLAG_STRIKE.inv()
                in 30..37 -> fg = ANSI16[c - 30]
                39 -> fg = COLOR_DEFAULT
                in 40..47 -> bg = ANSI16[c - 40]
                49 -> bg = COLOR_DEFAULT
                in 90..97 -> fg = ANSI16[8 + (c - 90)]
                in 100..107 -> bg = ANSI16[8 + (c - 100)]
                38,
                48 -> {
                    val mode = rawParts.getOrNull(i + 1)?.toIntOrNull() ?: -1
                    if (mode == 5 && i + 2 < rawParts.size) {
                        val n = rawParts[i + 2].toIntOrNull() ?: 0
                        val color = color256(n)
                        if (c == 38) fg = color else bg = color
                        i += 2
                    } else if (mode == 2 && i + 4 < rawParts.size) {
                        val r = rawParts[i + 2].toIntOrNull() ?: 0
                        val g = rawParts[i + 3].toIntOrNull() ?: 0
                        val b = rawParts[i + 4].toIntOrNull() ?: 0
                        val color = rgb(r, g, b)
                        if (c == 38) fg = color else bg = color
                        i += 4
                    }
                }
            }
            i++
        }
        style = CellStyle(fg = fg, bg = bg, flags = flags)
    }

    private fun newGrid(c: Int, r: Int): MutableList<Array<Cell>> =
        MutableList(r) { makeRow(c, DEFAULT_STYLE) }

    private fun makeRow(c: Int, st: CellStyle): Array<Cell> {
        val blank = blankCell(st)
        return Array(c) { blank }
    }

    private fun blankCell(st: CellStyle): Cell =
        if (st == DEFAULT_STYLE) BLANK_DEFAULT_CELL else Cell(text = " ", style = st)

    private fun resizeGrid(
        old: MutableList<Array<Cell>>,
        nc: Int,
        nr: Int,
    ): MutableList<Array<Cell>> {
        val ng = newGrid(nc, nr)
        val copyRows = old.size.coerceAtMost(nr)
        for (r in 0 until copyRows) {
            val copyCols = old[r].size.coerceAtMost(nc)
            for (c in 0 until copyCols) {
                ng[r][c] = old[r][c]
            }
        }
        return ng
    }

    companion object {
        const val COLOR_DEFAULT: Int = 0
        const val DEFAULT_FG: Int = 0xFFE2E8F0.toInt()
        const val DEFAULT_BG: Int = 0xFF0B0E14.toInt()

        const val FLAG_BOLD = 1 shl 0
        const val FLAG_DIM = 1 shl 1
        const val FLAG_ITALIC = 1 shl 2
        const val FLAG_UNDERLINE = 1 shl 3
        const val FLAG_INVERSE = 1 shl 4
        const val FLAG_STRIKE = 1 shl 5

        val DEFAULT_STYLE = CellStyle()
        private val BLANK_DEFAULT_CELL = Cell(" ", DEFAULT_STYLE, 1, false)

        // Catppuccin Mocha palette matching tabnet/web/vt100.js.
        val ANSI16: IntArray =
            intArrayOf(
                0xFF181A24.toInt(),
                0xFFF38BA8.toInt(),
                0xFFA6E3A1.toInt(),
                0xFFF9E2AF.toInt(),
                0xFF89B4FA.toInt(),
                0xFFCBA6F7.toInt(),
                0xFF94E2D5.toInt(),
                0xFFCDD6F4.toInt(),
                0xFF585B70.toInt(),
                0xFFF38BA8.toInt(),
                0xFFA6E3A1.toInt(),
                0xFFF9E2AF.toInt(),
                0xFF89B4FA.toInt(),
                0xFFF5C2E7.toInt(),
                0xFF94E2D5.toInt(),
                0xFFFFFFFF.toInt(),
            )

        private val CUBE_STEPS = intArrayOf(0, 95, 135, 175, 215, 255)

        fun rgb(r: Int, g: Int, b: Int): Int =
            (0xFF shl 24) or
                ((r.coerceIn(0, 255)) shl 16) or
                ((g.coerceIn(0, 255)) shl 8) or
                (b.coerceIn(0, 255))

        fun color256(n: Int): Int {
            if (n < 0 || n > 255) return COLOR_DEFAULT
            if (n < 16) return ANSI16[n]
            if (n >= 232) {
                val v = 8 + (n - 232) * 10
                return rgb(v, v, v)
            }
            val idx = n - 16
            val r = idx / 36
            val g = (idx % 36) / 6
            val b = idx % 6
            return rgb(CUBE_STEPS[r], CUBE_STEPS[g], CUBE_STEPS[b])
        }

        private fun isZeroWidth(cp: Int): Boolean {
            if (cp == 0x200D || cp == 0xFE0E || cp == 0xFE0F) return true
            val type = Character.getType(cp)
            return type == Character.NON_SPACING_MARK.toInt() ||
                type == Character.ENCLOSING_MARK.toInt()
        }

        private fun isWideChar(cp: Int): Boolean {
            if (cp < 0x1100) return false
            return (cp in 0x1100..0x115F) ||
                (cp in 0x2329..0x232A) ||
                (cp in 0x2E80..0xA4CF && cp != 0x303F) ||
                (cp in 0xAC00..0xD7A3) ||
                (cp in 0xF900..0xFAFF) ||
                (cp in 0xFE10..0xFE19) ||
                (cp in 0xFE30..0xFE6F) ||
                (cp in 0xFF00..0xFF60) ||
                (cp in 0xFFE0..0xFFE6) ||
                (cp in 0x1F300..0x1FAFF) ||
                (cp in 0x20000..0x2FFFD)
        }
    }
}
