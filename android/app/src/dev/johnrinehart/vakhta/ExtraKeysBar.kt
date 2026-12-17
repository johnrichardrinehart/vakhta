package dev.johnrinehart.vakhta

import android.content.Context
import android.graphics.Typeface
import android.transition.AutoTransition
import android.transition.TransitionManager
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.MotionEvent
import android.view.View
import android.view.ViewConfiguration
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.TextView
import dev.johnrinehart.vakhta.core.TerminalKey
import kotlin.math.abs

/**
 * Mobile terminal extra-keys bar docked directly above the soft keyboard.
 *
 * Supports two layouts toggled without any header button:
 * - **Single-row horizontal scroll** (compact, fading horizontal edges)
 * - **Stacked multi-row grid** (3 full-width rows, zero horizontal scroll)
 *
 * Toggle by tapping the top drag-pill handle, or by swiping up to expand into stacked rows and
 * swiping down to collapse back to a single row.
 */
class ExtraKeysBar(
    context: Context,
    initialStacked: Boolean,
    private val onSpecialKey: (TerminalKey) -> Unit,
    private val onRawSeq: (String) -> Unit,
    private val onPaste: () -> Unit,
    private val onFontStep: (Float) -> Unit,
    private val onLayoutModeChanged: (Boolean) -> Unit,
) : LinearLayout(context) {
    private sealed class KeyAction {
        data class Special(val key: TerminalKey) : KeyAction()

        data class Raw(val seq: String) : KeyAction()

        data object ToggleCtrl : KeyAction()

        data object ToggleAlt : KeyAction()

        data object Paste : KeyAction()

        data class FontStep(val delta: Float) : KeyAction()
    }

    private enum class KeyTone {
        NORMAL,
        MODIFIER,
        ACCENT,
        ARROW,
    }

    private data class KeyDef(
        val label: String,
        val action: KeyAction,
        val tone: KeyTone = KeyTone.NORMAL,
    )

    var ctrlArmed: Boolean = false
        private set

    var altArmed: Boolean = false
        private set

    var isStacked: Boolean = initialStacked
        private set

    private val handlePill: View
    private val handleHint: TextView
    private val scrollModeView: HorizontalScrollView
    private val stackedModeView: LinearLayout
    private val ctrlButtons = ArrayList<TextView>(2)
    private val altButtons = ArrayList<TextView>(2)

    private val touchSlop = ViewConfiguration.get(context).scaledTouchSlop
    private var downX = 0f
    private var downY = 0f
    private var verticalSwipeHandled = false
    private var cancelActiveRepeat: (() -> Unit)? = null

    private val stackedRows: List<List<KeyDef>> =
        listOf(
            listOf(KEY_ESC, KEY_TAB, KEY_CTRL, KEY_ALT, KEY_CTRL_C, KEY_CTRL_D, KEY_CTRL_L),
            listOf(KEY_LEFT, KEY_DOWN, KEY_UP, KEY_RIGHT, KEY_HOME, KEY_END),
            listOf(KEY_PGUP, KEY_PGDN, KEY_CTRL_RB, KEY_PASTE, KEY_FONT_DOWN, KEY_FONT_UP),
        )

    private val singleRowKeys: List<KeyDef> =
        listOf(
            KEY_ESC,
            KEY_TAB,
            KEY_CTRL,
            KEY_ALT,
            KEY_LEFT,
            KEY_DOWN,
            KEY_UP,
            KEY_RIGHT,
            KEY_CTRL_C,
            KEY_CTRL_D,
            KEY_CTRL_L,
            KEY_CTRL_RB,
            KEY_HOME,
            KEY_END,
            KEY_PGUP,
            KEY_PGDN,
            KEY_PASTE,
            KEY_FONT_DOWN,
            KEY_FONT_UP,
        )

    init {
        orientation = VERTICAL
        setBackgroundColor(context.getColor(R.color.panel))

        // Tactile bottom-sheet-style drag handle strip: tap or swipe up/down to toggle layout.
        handlePill =
            View(context).apply {
                setBackgroundResource(R.drawable.bg_grabber_pill)
                layoutParams = FrameLayout.LayoutParams(dp(38f), dp(3.5f), Gravity.CENTER)
            }
        handleHint =
            TextView(context).apply {
                typeface = Typeface.MONOSPACE
                textSize = 9.5f
                setTextColor(context.getColor(R.color.muted))
                gravity = Gravity.CENTER_VERTICAL
                layoutParams =
                    FrameLayout.LayoutParams(
                            FrameLayout.LayoutParams.WRAP_CONTENT,
                            FrameLayout.LayoutParams.MATCH_PARENT,
                            Gravity.END or Gravity.CENTER_VERTICAL,
                        )
                        .apply { marginEnd = dp(10f) }
            }
        val handleStrip =
            FrameLayout(context).apply {
                contentDescription = "Toggle extra keys between single-row scroll and stacked grid"
                isClickable = true
                isFocusable = false
                layoutParams = LayoutParams(LayoutParams.MATCH_PARENT, dp(18f))
                addView(handlePill)
                addView(handleHint)
                setOnClickListener { setStacked(!isStacked, animate = true, notify = true) }
                setOnTouchListener { v, ev ->
                    when (ev.actionMasked) {
                        MotionEvent.ACTION_DOWN ->
                            handlePill.setBackgroundResource(R.drawable.bg_grabber_pill_active)
                        MotionEvent.ACTION_UP,
                        MotionEvent.ACTION_CANCEL ->
                            handlePill.setBackgroundResource(R.drawable.bg_grabber_pill)
                    }
                    v.onTouchEvent(ev)
                }
            }
        addView(handleStrip)

        // Single-row horizontal scroll view with subtle fading edges.
        val scrollRow =
            LinearLayout(context).apply {
                orientation = HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(6f), dp(2f), dp(6f), dp(6f))
            }
        for (def in singleRowKeys) {
            scrollRow.addView(buildKeyButton(def, fillWidth = false))
        }
        scrollModeView =
            HorizontalScrollView(context).apply {
                isHorizontalScrollBarEnabled = false
                isHorizontalFadingEdgeEnabled = true
                setFadingEdgeLength(dp(24f))
                addView(scrollRow)
            }
        addView(scrollModeView, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT))

        // Stacked multi-row grid (no horizontal scroll).
        stackedModeView =
            LinearLayout(context).apply {
                orientation = VERTICAL
                setPadding(dp(6f), dp(2f), dp(6f), dp(6f))
            }
        for ((rowIdx, rowDefs) in stackedRows.withIndex()) {
            val rowLayout =
                LinearLayout(context).apply {
                    orientation = HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    layoutParams =
                        LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT).apply {
                            if (rowIdx > 0) topMargin = dp(4f)
                        }
                }
            for ((colIdx, def) in rowDefs.withIndex()) {
                val btn = buildKeyButton(def, fillWidth = true)
                val lp = btn.layoutParams as LayoutParams
                if (colIdx == rowDefs.lastIndex) {
                    lp.marginEnd = 0
                }
                rowLayout.addView(btn)
            }
            stackedModeView.addView(rowLayout)
        }
        addView(stackedModeView, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT))

        applyLayoutMode(animate = false)
        refreshModifierVisuals()
    }

    override fun onDetachedFromWindow() {
        cancelActiveRepeat?.invoke()
        cancelActiveRepeat = null
        super.onDetachedFromWindow()
    }

    override fun onInterceptTouchEvent(ev: MotionEvent): Boolean {
        when (ev.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                downX = ev.x
                downY = ev.y
                verticalSwipeHandled = false
            }
            MotionEvent.ACTION_MOVE -> {
                if (!verticalSwipeHandled) {
                    val dx = ev.x - downX
                    val dy = ev.y - downY
                    if (abs(dy) > touchSlop * 1.25f && abs(dy) > abs(dx) * 1.4f) {
                        val wantsStacked = dy < 0f
                        verticalSwipeHandled = true
                        if (wantsStacked != isStacked) {
                            setStacked(wantsStacked, animate = true, notify = true)
                        }
                        return true
                    }
                }
            }
            MotionEvent.ACTION_UP,
            MotionEvent.ACTION_CANCEL -> {
                verticalSwipeHandled = false
            }
        }
        return super.onInterceptTouchEvent(ev)
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        if (verticalSwipeHandled) {
            if (
                event.actionMasked == MotionEvent.ACTION_UP ||
                    event.actionMasked == MotionEvent.ACTION_CANCEL
            ) {
                verticalSwipeHandled = false
                handlePill.setBackgroundResource(R.drawable.bg_grabber_pill)
            }
            return true
        }
        return super.onTouchEvent(event)
    }

    fun setStacked(stacked: Boolean, animate: Boolean = true, notify: Boolean = false) {
        if (isStacked == stacked) return
        isStacked = stacked
        performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
        applyLayoutMode(animate = animate)
        if (notify) {
            onLayoutModeChanged(stacked)
        }
    }

    fun consumeCtrl(): Boolean {
        if (!ctrlArmed) return false
        ctrlArmed = false
        refreshModifierVisuals()
        return true
    }

    fun consumeAlt(): Boolean {
        if (!altArmed) return false
        altArmed = false
        refreshModifierVisuals()
        return true
    }

    private fun applyLayoutMode(animate: Boolean) {
        if (animate) {
            val transitionRoot = (parent as? ViewGroup) ?: this
            TransitionManager.beginDelayedTransition(
                transitionRoot,
                AutoTransition().apply { duration = 160L },
            )
        }
        scrollModeView.visibility = if (isStacked) View.GONE else View.VISIBLE
        stackedModeView.visibility = if (isStacked) View.VISIBLE else View.GONE
        handleHint.text = if (isStacked) "⌄" else "⌃"
    }

    private fun buildKeyButton(def: KeyDef, fillWidth: Boolean): TextView {
        val btn =
            TextView(context).apply {
                text = def.label
                typeface =
                    if (def.tone == KeyTone.ARROW) {
                        Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
                    } else {
                        Typeface.MONOSPACE
                    }
                textSize = if (def.tone == KeyTone.ARROW) 13.5f else 11.5f
                gravity = Gravity.CENTER
                isSingleLine = true
                setTextColor(
                    context.getColor(if (def.tone == KeyTone.ACCENT) R.color.cyan else R.color.text)
                )
                setBackgroundResource(R.drawable.bg_extra_key)
                if (fillWidth) {
                    setPadding(dp(4f), dp(8f), dp(4f), dp(8f))
                    layoutParams =
                        LayoutParams(0, LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(4f) }
                } else {
                    minWidth = dp(42f)
                    setPadding(dp(10f), dp(8f), dp(10f), dp(8f))
                    layoutParams =
                        LayoutParams(LayoutParams.WRAP_CONTENT, LayoutParams.WRAP_CONTENT).apply {
                            marginEnd = dp(5f)
                        }
                }
                if (def.tone == KeyTone.ARROW) {
                    isClickable = true
                    var repeated = false
                    val repeatRunnable =
                        object : Runnable {
                            override fun run() {
                                if (!repeated) {
                                    repeated = true
                                    performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
                                }
                                dispatchAction(def.action)
                                postDelayed(this, ARROW_REPEAT_INTERVAL_MS)
                            }
                        }
                    val stopRepeat = {
                        removeCallbacks(repeatRunnable)
                        isPressed = false
                    }
                    setOnTouchListener { v, ev ->
                        when (ev.actionMasked) {
                            MotionEvent.ACTION_DOWN -> {
                                cancelActiveRepeat?.invoke()
                                repeated = false
                                v.isPressed = true
                                cancelActiveRepeat = stopRepeat
                                v.postDelayed(repeatRunnable, ARROW_REPEAT_DELAY_MS)
                                true
                            }
                            MotionEvent.ACTION_UP -> {
                                stopRepeat()
                                if (cancelActiveRepeat === stopRepeat) cancelActiveRepeat = null
                                if (!repeated) {
                                    v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
                                    dispatchAction(def.action)
                                    v.performClick()
                                }
                                true
                            }
                            MotionEvent.ACTION_CANCEL -> {
                                stopRepeat()
                                if (cancelActiveRepeat === stopRepeat) cancelActiveRepeat = null
                                true
                            }
                            else -> false
                        }
                    }
                } else {
                    setOnClickListener {
                        performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
                        dispatchAction(def.action)
                    }
                }
            }
        when (def.action) {
            KeyAction.ToggleCtrl -> ctrlButtons.add(btn)
            KeyAction.ToggleAlt -> altButtons.add(btn)
            else -> Unit
        }
        return btn
    }

    private fun dispatchAction(action: KeyAction) {
        when (action) {
            is KeyAction.Special -> onSpecialKey(action.key)
            is KeyAction.Raw -> onRawSeq(action.seq)
            KeyAction.ToggleCtrl -> {
                ctrlArmed = !ctrlArmed
                refreshModifierVisuals()
            }
            KeyAction.ToggleAlt -> {
                altArmed = !altArmed
                refreshModifierVisuals()
            }
            KeyAction.Paste -> onPaste()
            is KeyAction.FontStep -> onFontStep(action.delta)
        }
    }

    private fun refreshModifierVisuals() {
        applyModifierVisuals(ctrlButtons, ctrlArmed)
        applyModifierVisuals(altButtons, altArmed)
    }

    private fun applyModifierVisuals(buttons: List<TextView>, armed: Boolean) {
        val bg = if (armed) R.drawable.bg_extra_key_active else R.drawable.bg_extra_key
        val fg = context.getColor(if (armed) R.color.accent else R.color.text)
        for (btn in buttons) {
            btn.setBackgroundResource(bg)
            btn.setTextColor(fg)
        }
    }

    companion object {
        private const val ARROW_REPEAT_DELAY_MS = 320L
        private const val ARROW_REPEAT_INTERVAL_MS = 55L

        private val KEY_ESC = KeyDef("ESC", KeyAction.Special(TerminalKey.ESCAPE))
        private val KEY_TAB = KeyDef("TAB", KeyAction.Special(TerminalKey.TAB))
        private val KEY_CTRL = KeyDef("CTRL", KeyAction.ToggleCtrl, KeyTone.MODIFIER)
        private val KEY_ALT = KeyDef("ALT", KeyAction.ToggleAlt, KeyTone.MODIFIER)
        private val KEY_CTRL_C = KeyDef("^C", KeyAction.Raw("\u0003"), KeyTone.ACCENT)
        private val KEY_CTRL_D = KeyDef("^D", KeyAction.Raw("\u0004"), KeyTone.ACCENT)
        private val KEY_CTRL_L = KeyDef("^L", KeyAction.Raw("\u000C"), KeyTone.ACCENT)
        private val KEY_CTRL_RB = KeyDef("^]", KeyAction.Raw("\u001D"), KeyTone.ACCENT)
        private val KEY_LEFT = KeyDef("←", KeyAction.Special(TerminalKey.LEFT), KeyTone.ARROW)
        private val KEY_DOWN = KeyDef("↓", KeyAction.Special(TerminalKey.DOWN), KeyTone.ARROW)
        private val KEY_UP = KeyDef("↑", KeyAction.Special(TerminalKey.UP), KeyTone.ARROW)
        private val KEY_RIGHT = KeyDef("→", KeyAction.Special(TerminalKey.RIGHT), KeyTone.ARROW)
        private val KEY_HOME = KeyDef("HOME", KeyAction.Special(TerminalKey.HOME))
        private val KEY_END = KeyDef("END", KeyAction.Special(TerminalKey.END))
        private val KEY_PGUP = KeyDef("PGUP", KeyAction.Special(TerminalKey.PAGE_UP))
        private val KEY_PGDN = KeyDef("PGDN", KeyAction.Special(TerminalKey.PAGE_DOWN))
        private val KEY_PASTE = KeyDef("PASTE", KeyAction.Paste)
        private val KEY_FONT_DOWN = KeyDef("A-", KeyAction.FontStep(-1.0f))
        private val KEY_FONT_UP = KeyDef("A+", KeyAction.FontStep(1.0f))
    }
}
