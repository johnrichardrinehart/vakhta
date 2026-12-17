package dev.johnrinehart.vakhta

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Rect
import android.graphics.Typeface
import android.os.Build
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.util.TypedValue
import android.view.GestureDetector
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.ScrollCaptureCallback
import android.view.ScrollCaptureSession
import android.view.View
import android.view.inputmethod.BaseInputConnection
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import android.view.inputmethod.InputMethodManager
import android.view.inputmethod.TextAttribute
import android.widget.OverScroller
import dev.johnrinehart.vakhta.core.KeyEncoder
import dev.johnrinehart.vakhta.core.ScrollCaptureGeometry
import dev.johnrinehart.vakhta.core.TerminalKey
import dev.johnrinehart.vakhta.core.Vt100Terminal
import java.util.concurrent.atomic.AtomicBoolean
import java.util.function.Consumer
import kotlin.math.ceil
import kotlin.math.floor
import kotlin.math.roundToInt

/**
 * Hardware-accelerated Canvas renderer for [Vt100Terminal] with Android IME input, physical
 * keyboard mapping, scrollback fling, and pinch-to-zoom.
 */
class TerminalView(
    context: Context,
    private val terminal: Vt100Terminal,
) : View(context) {
    interface Callbacks {
        fun onInput(data: String)

        fun onDimensionsChanged(cols: Int, rows: Int)

        fun onFontSizeChanged(sp: Float)

        fun onLongPressMenu()

        fun consumeCtrl(): Boolean

        fun consumeAlt(): Boolean
    }

    var callbacks: Callbacks? = null

    private var fontSizeSp: Float = ProfileStore.DEFAULT_FONT_SIZE_SP
    private val textPaint =
        Paint(Paint.ANTI_ALIAS_FLAG).apply {
            typeface = Typeface.MONOSPACE
            color = Vt100Terminal.DEFAULT_FG
        }
    private val bgPaint = Paint()
    private val cursorPaint = Paint()
    private val runText = StringBuilder(128)

    private val regularTypeface = Typeface.MONOSPACE
    private val boldTypeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
    private val italicTypeface = Typeface.create(Typeface.MONOSPACE, Typeface.ITALIC)
    private val boldItalicTypeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD_ITALIC)

    private var cellWidth: Float = 16f
    private var cellHeight: Float = 32f
    private var cellBaseline: Float = 24f
    private var lastReportedCols: Int = -1
    private var lastReportedRows: Int = -1

    // Vertical scrollback offset in pixels above the live bottom (0 = pinned to bottom).
    private var scrollOffsetPx: Float = 0f
    private var maxScrollPx: Float = 0f
    private val scroller = OverScroller(context)

    private val padH: Int = dp(8f)
    private val padV: Int = dp(6f)

    private val gestureDetector =
        GestureDetector(
            context,
            object : GestureDetector.SimpleOnGestureListener() {
                override fun onDown(e: MotionEvent): Boolean {
                    if (!scroller.isFinished) scroller.abortAnimation()
                    return true
                }

                override fun onSingleTapUp(e: MotionEvent): Boolean {
                    requestFocusAndKeyboard()
                    return true
                }

                override fun onLongPress(e: MotionEvent) {
                    callbacks?.onLongPressMenu()
                }

                override fun onScroll(
                    e1: MotionEvent?,
                    e2: MotionEvent,
                    distanceX: Float,
                    distanceY: Float,
                ): Boolean {
                    if (maxScrollPx <= 0f) return false
                    // Dragging down (distanceY < 0) moves further up into scrollback.
                    scrollOffsetPx = (scrollOffsetPx - distanceY).coerceIn(0f, maxScrollPx)
                    invalidate()
                    return true
                }

                override fun onFling(
                    e1: MotionEvent?,
                    e2: MotionEvent,
                    velocityX: Float,
                    velocityY: Float,
                ): Boolean {
                    if (maxScrollPx <= 0f) return false
                    scroller.fling(
                        0,
                        scrollOffsetPx.roundToInt(),
                        0,
                        velocityY.roundToInt(),
                        0,
                        0,
                        0,
                        maxScrollPx.roundToInt(),
                    )
                    postInvalidateOnAnimation()
                    return true
                }
            },
        )

    private val scaleDetector =
        ScaleGestureDetector(
            context,
            object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
                override fun onScale(detector: ScaleGestureDetector): Boolean {
                    val next = (fontSizeSp * detector.scaleFactor).coerceIn(8f, 24f)
                    if (kotlin.math.abs(next - fontSizeSp) >= 0.25f) {
                        setFontSizeSp(next, notify = true)
                    }
                    return true
                }
            },
        )

    private val uiHandler = Handler(Looper.getMainLooper())
    private val invalidatePending = AtomicBoolean(false)
    private val invalidateRunnable = Runnable {
        invalidatePending.set(false)
        invalidate()
    }
    private val dirtyCallback: () -> Unit = {
        if (invalidatePending.compareAndSet(false, true)) {
            uiHandler.post(invalidateRunnable)
        }
    }

    private data class ActiveScrollCapture(
        val snapshot: Vt100Terminal.RenderSnapshot,
        val geometry: ScrollCaptureGeometry,
    )

    private var activeScrollCapture: ActiveScrollCapture? = null

    init {
        isFocusable = true
        isFocusableInTouchMode = true
        isClickable = true
        setBackgroundColor(Vt100Terminal.DEFAULT_BG)
        updateMetrics()
        if (Build.VERSION.SDK_INT >= 31) {
            scrollCaptureHint = SCROLL_CAPTURE_HINT_INCLUDE
            setScrollCaptureCallback(TerminalScrollCaptureCallback())
        }
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        terminal.setDirtyListener(dirtyCallback)
        invalidate()
    }

    override fun onDetachedFromWindow() {
        activeScrollCapture = null
        terminal.setDirtyListener(null)
        uiHandler.removeCallbacks(invalidateRunnable)
        invalidatePending.set(false)
        super.onDetachedFromWindow()
    }

    override fun onWindowFocusChanged(hasWindowFocus: Boolean) {
        super.onWindowFocusChanged(hasWindowFocus)
        if (hasWindowFocus) {
            invalidate()
        }
    }

    override fun onVisibilityChanged(changedView: View, visibility: Int) {
        super.onVisibilityChanged(changedView, visibility)
        if (visibility == VISIBLE) {
            invalidate()
        }
    }

    fun setFontSizeSp(sp: Float, notify: Boolean = false) {
        fontSizeSp = sp.coerceIn(8f, 24f)
        updateMetrics()
        recomputeDimsIfLaidOut()
        invalidate()
        if (notify) {
            callbacks?.onFontSizeChanged(fontSizeSp)
        }
    }

    fun getFontSizeSp(): Float = fontSizeSp

    fun scrollToBottom() {
        if (scrollOffsetPx != 0f) {
            scrollOffsetPx = 0f
            invalidate()
        }
    }

    fun requestFocusAndKeyboard() {
        requestFocus()
        val imm = context.getSystemService(InputMethodManager::class.java)
        imm?.showSoftInput(this, InputMethodManager.SHOW_IMPLICIT)
    }

    fun hideKeyboard() {
        val imm = context.getSystemService(InputMethodManager::class.java)
        imm?.hideSoftInputFromWindow(windowToken, 0)
    }

    private fun updateMetrics() {
        val px =
            TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_SP,
                fontSizeSp,
                resources.displayMetrics,
            )
        textPaint.textSize = px
        textPaint.typeface = regularTypeface
        cellWidth = textPaint.measureText("M").coerceAtLeast(6f)
        val fm = textPaint.fontMetrics
        cellHeight =
            ceil((fm.descent - fm.ascent + fm.leading).toDouble()).toFloat().coerceAtLeast(10f)
        cellBaseline = -fm.ascent
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        recomputeDimsIfLaidOut()
    }

    fun recomputeDimsIfLaidOut() {
        val availW = (width - padH * 2).coerceAtLeast(0)
        val availH = (height - padV * 2).coerceAtLeast(0)
        if (availW <= 0 || availH <= 0) return
        val cols = floor((availW / cellWidth).toDouble()).toInt().coerceIn(24, 240)
        val rows = floor((availH / cellHeight).toDouble()).toInt().coerceIn(8, 120)
        if (cols != lastReportedCols || rows != lastReportedRows) {
            lastReportedCols = cols
            lastReportedRows = rows
            callbacks?.onDimensionsChanged(cols, rows)
        }
    }

    override fun onCheckIsTextEditor(): Boolean = true

    override fun onCreateInputConnection(outAttrs: EditorInfo): InputConnection {
        // TYPE_NULL disables IME composing/autocorrect/surrounding-text IPC stalls
        // (matching Termux), delivering keystrokes immediately to the local PTY.
        outAttrs.inputType = InputType.TYPE_NULL
        outAttrs.imeOptions = EditorInfo.IME_FLAG_NO_FULLSCREEN or EditorInfo.IME_ACTION_NONE
        return TerminalInputConnection(this)
    }

    private inner class TerminalInputConnection(targetView: View) :
        BaseInputConnection(targetView, false) {
        private var composingText: String = ""
        private val recentSent = StringBuilder(64)

        private fun recordSent(str: String) {
            if (str.isEmpty()) return
            for (ch in str) {
                if (ch == '\r' || ch == '\n' || ch.code < 0x20 || ch == '\u007F') {
                    recentSent.setLength(0)
                } else {
                    recentSent.append(ch)
                }
            }
            if (recentSent.length > 64) {
                var cut = recentSent.length - 64
                if (cut < recentSent.length && Character.isLowSurrogate(recentSent[cut])) {
                    cut++
                }
                recentSent.delete(0, cut)
            }
        }

        private fun popRecentCodePoints(count: Int) {
            var remaining = count
            while (remaining > 0 && recentSent.isNotEmpty()) {
                val lastIdx = recentSent.length - 1
                val drop =
                    if (
                        lastIdx >= 1 &&
                            Character.isLowSurrogate(recentSent[lastIdx]) &&
                            Character.isHighSurrogate(recentSent[lastIdx - 1])
                    ) {
                        2
                    } else {
                        1
                    }
                recentSent.setLength(recentSent.length - drop)
                remaining--
            }
        }

        private fun utf16CharsToBackspaces(utf16Count: Int): Int {
            var remainingChars = utf16Count
            var codePoints = 0
            while (remainingChars > 0 && recentSent.isNotEmpty()) {
                val lastIdx = recentSent.length - 1
                val isPair =
                    lastIdx >= 1 &&
                        Character.isLowSurrogate(recentSent[lastIdx]) &&
                        Character.isHighSurrogate(recentSent[lastIdx - 1])
                if (isPair) {
                    recentSent.setLength(recentSent.length - 2)
                    remainingChars = (remainingChars - 2).coerceAtLeast(0)
                } else {
                    recentSent.setLength(recentSent.length - 1)
                    remainingChars--
                }
                codePoints++
            }
            return codePoints + remainingChars
        }

        override fun commitText(text: CharSequence?, newCursorPosition: Int): Boolean {
            composingText = ""
            val str = text?.toString().orEmpty()
            if (str.isNotEmpty()) {
                recordSent(str)
                dispatchTextFromIme(str)
            }
            return true
        }

        override fun setComposingText(text: CharSequence?, newCursorPosition: Int): Boolean {
            val next = text?.toString().orEmpty()
            // Send incremental diff immediately so terminal apps see characters live even on
            // keyboards that compose words despite NO_SUGGESTIONS.
            var common = 0
            val minLen = composingText.length.coerceAtMost(next.length)
            while (common < minLen && composingText[common] == next[common]) {
                common++
            }
            if (
                common > 0 &&
                    common < composingText.length &&
                    Character.isLowSurrogate(composingText[common]) &&
                    Character.isHighSurrogate(composingText[common - 1])
            ) {
                common--
            }
            val deletions =
                if (common < composingText.length) {
                    Character.codePointCount(composingText, common, composingText.length)
                } else {
                    0
                }
            if (deletions > 0) {
                popRecentCodePoints(deletions)
                dispatchRawInput("\u007F".repeat(deletions))
            }
            if (next.length > common) {
                val added = next.substring(common)
                recordSent(added)
                dispatchTextFromIme(added)
            }
            composingText = next
            return true
        }

        override fun finishComposingText(): Boolean {
            composingText = ""
            return true
        }

        override fun deleteSurroundingText(beforeLength: Int, afterLength: Int): Boolean {
            composingText = ""
            if (beforeLength > 0) {
                val backspaces = utf16CharsToBackspaces(beforeLength)
                if (backspaces > 0) {
                    dispatchRawInput("\u007F".repeat(backspaces))
                }
            }
            if (afterLength > 0) {
                dispatchRawInput("\u001B[3~".repeat(afterLength))
            }
            return true
        }

        override fun deleteSurroundingTextInCodePoints(
            beforeLength: Int,
            afterLength: Int,
        ): Boolean {
            composingText = ""
            if (beforeLength > 0) {
                popRecentCodePoints(beforeLength)
                dispatchRawInput("\u007F".repeat(beforeLength))
            }
            if (afterLength > 0) {
                dispatchRawInput("\u001B[3~".repeat(afterLength))
            }
            return true
        }

        override fun replaceText(
            start: Int,
            end: Int,
            text: CharSequence,
            newCursorPosition: Int,
            textAttribute: TextAttribute?,
        ): Boolean {
            composingText = ""
            val deletions = (end - start).coerceAtLeast(0)
            if (deletions > 0) {
                val backspaces = utf16CharsToBackspaces(deletions)
                if (backspaces > 0) {
                    dispatchRawInput("\u007F".repeat(backspaces))
                }
            }
            val str = text.toString()
            if (str.isNotEmpty()) {
                recordSent(str)
                dispatchTextFromIme(str)
            }
            return true
        }

        @Suppress("DEPRECATION")
        override fun sendKeyEvent(event: KeyEvent): Boolean {
            if (event.action == KeyEvent.ACTION_DOWN) {
                if (handleHardwareKeyDown(event.keyCode, event)) {
                    return true
                }
            } else if (event.action == KeyEvent.ACTION_MULTIPLE) {
                val chars = event.characters
                if (!chars.isNullOrEmpty()) {
                    dispatchTextFromIme(chars)
                    return true
                }
                if (
                    event.keyCode != KeyEvent.KEYCODE_UNKNOWN &&
                        handleHardwareKeyDown(event.keyCode, event)
                ) {
                    return true
                }
            }
            return super.sendKeyEvent(event)
        }
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
        if (handleHardwareKeyDown(keyCode, event)) {
            return true
        }
        return super.onKeyDown(keyCode, event)
    }

    @Suppress("DEPRECATION")
    override fun onKeyMultiple(keyCode: Int, repeatCount: Int, event: KeyEvent): Boolean {
        val chars = event.characters
        if (!chars.isNullOrEmpty()) {
            dispatchTextFromIme(chars)
            return true
        }
        return super.onKeyMultiple(keyCode, repeatCount, event)
    }

    private fun handleHardwareKeyDown(keyCode: Int, event: KeyEvent): Boolean {
        val special =
            when (keyCode) {
                KeyEvent.KEYCODE_ENTER,
                KeyEvent.KEYCODE_NUMPAD_ENTER -> TerminalKey.ENTER
                KeyEvent.KEYCODE_DEL -> TerminalKey.BACKSPACE
                KeyEvent.KEYCODE_FORWARD_DEL -> TerminalKey.DELETE
                KeyEvent.KEYCODE_TAB -> TerminalKey.TAB
                KeyEvent.KEYCODE_ESCAPE -> TerminalKey.ESCAPE
                KeyEvent.KEYCODE_DPAD_UP -> TerminalKey.UP
                KeyEvent.KEYCODE_DPAD_DOWN -> TerminalKey.DOWN
                KeyEvent.KEYCODE_DPAD_LEFT -> TerminalKey.LEFT
                KeyEvent.KEYCODE_DPAD_RIGHT -> TerminalKey.RIGHT
                KeyEvent.KEYCODE_MOVE_HOME -> TerminalKey.HOME
                KeyEvent.KEYCODE_MOVE_END -> TerminalKey.END
                KeyEvent.KEYCODE_PAGE_UP -> TerminalKey.PAGE_UP
                KeyEvent.KEYCODE_PAGE_DOWN -> TerminalKey.PAGE_DOWN
                else -> null
            }
        if (special != null) {
            val ctrl = event.isCtrlPressed || (callbacks?.consumeCtrl() == true)
            val alt = event.isAltPressed || (callbacks?.consumeAlt() == true)
            val seq =
                KeyEncoder.encodeSpecial(
                    key = special,
                    applicationCursorKeys = terminal.applicationCursorKeys,
                    ctrl = ctrl,
                    alt = alt,
                )
            dispatchRawInput(seq)
            return true
        }

        val unicode =
            event.getUnicodeChar(
                event.metaState and KeyEvent.META_CTRL_MASK.inv() and KeyEvent.META_ALT_MASK.inv()
            )
        if (unicode != 0 && !event.isSystem) {
            val ch = unicode.toChar()
            val ctrl = event.isCtrlPressed || (callbacks?.consumeCtrl() == true)
            val alt = event.isAltPressed || (callbacks?.consumeAlt() == true)
            dispatchRawInput(KeyEncoder.encodeText(ch.toString(), ctrl = ctrl, alt = alt))
            return true
        }
        return false
    }

    private fun dispatchTextFromIme(str: String) {
        val ctrl = callbacks?.consumeCtrl() == true
        val alt = callbacks?.consumeAlt() == true
        val encoded = KeyEncoder.encodeText(str, ctrl = ctrl, alt = alt)
        dispatchRawInput(encoded)
    }

    private fun dispatchRawInput(data: String) {
        if (data.isEmpty()) return
        scrollToBottom()
        callbacks?.onInput(data)
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        var handled = scaleDetector.onTouchEvent(event)
        if (!scaleDetector.isInProgress) {
            handled = gestureDetector.onTouchEvent(event) || handled
        }
        return handled || super.onTouchEvent(event)
    }

    override fun canScrollVertically(direction: Int): Boolean {
        val currentMax = (terminal.scrollbackLineCount() * cellHeight).coerceAtLeast(0f)
        if (currentMax <= 0f) return false
        return if (direction < 0) {
            scrollOffsetPx < currentMax - 0.5f
        } else {
            scrollOffsetPx > 0.5f
        }
    }

    override fun computeScroll() {
        if (scroller.computeScrollOffset()) {
            scrollOffsetPx = scroller.currY.toFloat().coerceIn(0f, maxScrollPx)
            postInvalidateOnAnimation()
        }
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        canvas.drawColor(Vt100Terminal.DEFAULT_BG)

        val snap = terminal.snapshot()
        val scrollbackCount = snap.scrollback.size
        val totalRows = scrollbackCount + snap.rows
        maxScrollPx =
            if (snap.inAltScreen) {
                0f
            } else {
                (scrollbackCount * cellHeight).coerceAtLeast(0f)
            }
        if (snap.inAltScreen) {
            scrollOffsetPx = 0f
        } else if (scrollOffsetPx > maxScrollPx) {
            scrollOffsetPx = maxScrollPx
        }

        val topRowFloat = scrollbackCount - (scrollOffsetPx / cellHeight)
        val firstRow = floor(topRowFloat.toDouble()).toInt().coerceAtLeast(0)
        val visibleRows = ceil(((height - padV) / cellHeight).toDouble()).toInt() + 1
        val lastRow = (firstRow + visibleRows).coerceAtMost(totalRows - 1)
        val docTopPx = (scrollbackCount * cellHeight) - scrollOffsetPx

        drawRows(
            canvas = canvas,
            snap = snap,
            firstRow = firstRow,
            lastRow = lastRow,
            docTopPx = docTopPx,
        )

        // Subtle scrollback indicator pill if scrolled above live bottom.
        if (scrollOffsetPx > cellHeight) {
            val linesUp = (scrollOffsetPx / cellHeight).roundToInt()
            val badge = "↑ $linesUp"
            textPaint.typeface = boldTypeface
            textPaint.color = 0xFFE6E8F0.toInt()
            textPaint.alpha = 255
            textPaint.isUnderlineText = false
            textPaint.isStrikeThruText = false
            cursorPaint.color = 0xCC1D4273.toInt()
            val bw = textPaint.measureText(badge) + dp(14f)
            val bh = cellHeight + dp(6f)
            val bx = width - bw - dp(10f)
            val by = dp(8f).toFloat()
            canvas.drawRoundRect(
                bx,
                by,
                bx + bw,
                by + bh,
                dp(6f).toFloat(),
                dp(6f).toFloat(),
                cursorPaint,
            )
            canvas.drawText(badge, bx + dp(7f), by + cellBaseline + dp(2f), textPaint)
        }
    }

    private fun drawRows(
        canvas: Canvas,
        snap: Vt100Terminal.RenderSnapshot,
        firstRow: Int,
        lastRow: Int,
        docTopPx: Float,
    ) {
        if (firstRow > lastRow) return
        val scrollbackCount = snap.scrollback.size
        runText.ensureCapacity(snap.cols)
        for (absRow in firstRow..lastRow) {
            val rowCells =
                if (absRow < scrollbackCount) {
                    snap.scrollback[absRow]
                } else {
                    snap.grid[absRow - scrollbackCount]
                }
            val gridRow = absRow - scrollbackCount
            val cursorCol = if (snap.cursorVisible && gridRow == snap.cursorY) snap.cursorX else -1
            val yTop = (padV + absRow * cellHeight) - docTopPx
            val yBase = yTop + cellBaseline

            var col = 0
            val colCount = rowCells.size
            while (col < colCount) {
                val cell = rowCells[col]
                if (cell.continuation) {
                    col++
                    continue
                }
                val isCursor = col == cursorCol
                val st = cell.style

                // Batch consecutive 1-width cells sharing identical style (excluding cursor & wide
                // chars).
                if (!isCursor && cell.width == 1) {
                    runText.setLength(0)
                    runText.append(cell.text)
                    val startCol = col
                    var endCol = col + 1
                    while (endCol < colCount) {
                        val next = rowCells[endCol]
                        if (
                            endCol == cursorCol ||
                                next.continuation ||
                                next.width != 1 ||
                                next.style != st
                        ) {
                            break
                        }
                        runText.append(next.text)
                        endCol++
                    }
                    drawRun(
                        canvas = canvas,
                        text = runText,
                        startCol = startCol,
                        spanCols = endCol - startCol,
                        yTop = yTop,
                        yBase = yBase,
                        style = st,
                        isCursor = false,
                    )
                    col = endCol
                } else {
                    runText.setLength(0)
                    runText.append(cell.text)
                    drawRun(
                        canvas = canvas,
                        text = runText,
                        startCol = col,
                        spanCols = cell.width.coerceAtLeast(1),
                        yTop = yTop,
                        yBase = yBase,
                        style = st,
                        isCursor = isCursor,
                    )
                    col += cell.width.coerceAtLeast(1)
                }
            }
        }
    }

    private inner class TerminalScrollCaptureCallback : ScrollCaptureCallback {
        override fun onScrollCaptureSearch(signal: CancellationSignal, onReady: Consumer<Rect>) {
            if (signal.isCanceled) return
            val canCapture =
                isAttachedToWindow &&
                    visibility == VISIBLE &&
                    width > 0 &&
                    height > 0 &&
                    terminal.scrollbackLineCount() > 0
            onReady.accept(if (canCapture) Rect(0, 0, width, height) else Rect())
        }

        override fun onScrollCaptureStart(
            session: ScrollCaptureSession,
            signal: CancellationSignal,
            onReady: Runnable,
        ) {
            if (signal.isCanceled) return
            val snap = terminal.snapshot()
            val scrollbackCount = if (snap.inAltScreen) 0 else snap.scrollback.size
            val geometry =
                ScrollCaptureGeometry(
                    viewportWidth = width,
                    viewportHeight = height,
                    scrollbackRows = scrollbackCount,
                    gridRows = snap.rows,
                    padV = padV,
                    cellHeight = cellHeight,
                    initialScrollOffsetPx = if (snap.inAltScreen) 0f else scrollOffsetPx,
                )
            activeScrollCapture = ActiveScrollCapture(snapshot = snap, geometry = geometry)
            onReady.run()
        }

        override fun onScrollCaptureImageRequest(
            session: ScrollCaptureSession,
            signal: CancellationSignal,
            captureArea: Rect,
            onComplete: Consumer<Rect>,
        ) {
            if (signal.isCanceled) return
            val state = activeScrollCapture
            if (state == null) {
                onComplete.accept(Rect())
                return
            }
            val slice =
                state.geometry.clampCaptureArea(
                    reqLeft = captureArea.left,
                    reqTop = captureArea.top,
                    reqRight = captureArea.right,
                    reqBottom = captureArea.bottom,
                )
            if (slice == null) {
                onComplete.accept(Rect())
                return
            }
            val surface = session.surface
            if (!surface.isValid) {
                onComplete.accept(Rect())
                return
            }
            val canvas =
                try {
                    surface.lockHardwareCanvas()
                } catch (_: Throwable) {
                    onComplete.accept(Rect())
                    return
                }
            try {
                canvas.save()
                canvas.clipRect(0, 0, slice.width, slice.height)
                canvas.drawColor(Vt100Terminal.DEFAULT_BG)
                if (slice.left != 0) {
                    canvas.translate(-slice.left.toFloat(), 0f)
                }
                drawRows(
                    canvas = canvas,
                    snap = state.snapshot,
                    firstRow = slice.firstRow,
                    lastRow = slice.lastRow,
                    docTopPx = slice.docTopPx,
                )
                canvas.restore()
            } finally {
                surface.unlockCanvasAndPost(canvas)
            }
            onComplete.accept(Rect(slice.left, slice.top, slice.right, slice.bottom))
        }

        override fun onScrollCaptureEnd(onReady: Runnable) {
            activeScrollCapture = null
            onReady.run()
        }
    }

    private fun drawRun(
        canvas: Canvas,
        text: CharSequence,
        startCol: Int,
        spanCols: Int,
        yTop: Float,
        yBase: Float,
        style: Vt100Terminal.CellStyle,
        isCursor: Boolean,
    ) {
        val xLeft = padH + startCol * cellWidth
        val xRight = xLeft + spanCols * cellWidth

        var fg = if (style.fg != Vt100Terminal.COLOR_DEFAULT) style.fg else Vt100Terminal.DEFAULT_FG
        var bg = style.bg
        if (style.inverse || isCursor) {
            val oldFg = fg
            fg = if (bg != Vt100Terminal.COLOR_DEFAULT) bg else Vt100Terminal.DEFAULT_BG
            bg = oldFg
        }

        if (bg != Vt100Terminal.COLOR_DEFAULT) {
            bgPaint.color = bg
            canvas.drawRect(xLeft, yTop, xRight, yTop + cellHeight, bgPaint)
        }

        // Skip drawing pure whitespace when there is no underline/strike.
        if (!style.underline && !style.strike && isAllSpaces(text)) {
            return
        }

        textPaint.typeface =
            when {
                style.bold && style.italic -> boldItalicTypeface
                style.bold -> boldTypeface
                style.italic -> italicTypeface
                else -> regularTypeface
            }
        textPaint.color = fg
        textPaint.alpha = if (style.dim) 165 else 255
        textPaint.isUnderlineText = style.underline
        textPaint.isStrikeThruText = style.strike
        canvas.drawText(text, 0, text.length, xLeft, yBase, textPaint)
    }

    private fun isAllSpaces(cs: CharSequence): Boolean {
        for (i in 0 until cs.length) {
            if (cs[i] != ' ') return false
        }
        return true
    }
}
