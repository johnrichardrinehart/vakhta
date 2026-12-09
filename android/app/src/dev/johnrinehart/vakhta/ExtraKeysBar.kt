package dev.johnrinehart.vakhta

import android.content.Context
import android.graphics.Typeface
import android.view.Gravity
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.TextView
import dev.johnrinehart.vakhta.core.TerminalKey
import kotlin.math.roundToInt

/**
 * Compact mobile terminal shortcut strip docked directly above the soft keyboard. Provides sticky
 * CTRL/ALT modifiers, arrow keys, navigation keys, common control signals, clipboard paste, and
 * terminal font size controls.
 */
class ExtraKeysBar(
    context: Context,
    private val onSpecialKey: (TerminalKey) -> Unit,
    private val onRawSeq: (String) -> Unit,
    private val onPaste: () -> Unit,
    private val onFontStep: (Float) -> Unit,
) : HorizontalScrollView(context) {
    var ctrlArmed: Boolean = false
        private set

    var altArmed: Boolean = false
        private set

    private val ctrlBtn: TextView
    private val altBtn: TextView

    init {
        isHorizontalScrollBarEnabled = false
        setBackgroundColor(context.getColor(R.color.panel))
        val row =
            LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(6f), dp(5f), dp(6f), dp(5f))
            }

        row.addView(keyBtn("ESC") { onSpecialKey(TerminalKey.ESCAPE) })
        row.addView(keyBtn("TAB") { onSpecialKey(TerminalKey.TAB) })
        ctrlBtn =
            keyBtn("CTRL") {
                ctrlArmed = !ctrlArmed
                refreshModifierVisuals()
            }
        row.addView(ctrlBtn)
        altBtn =
            keyBtn("ALT") {
                altArmed = !altArmed
                refreshModifierVisuals()
            }
        row.addView(altBtn)

        row.addView(keyBtn("←") { onSpecialKey(TerminalKey.LEFT) })
        row.addView(keyBtn("↓") { onSpecialKey(TerminalKey.DOWN) })
        row.addView(keyBtn("↑") { onSpecialKey(TerminalKey.UP) })
        row.addView(keyBtn("→") { onSpecialKey(TerminalKey.RIGHT) })

        row.addView(keyBtn("^C") { onRawSeq("\u0003") })
        row.addView(keyBtn("^D") { onRawSeq("\u0004") })
        row.addView(keyBtn("^L") { onRawSeq("\u000C") })
        row.addView(keyBtn("^]") { onRawSeq("\u001D") })

        row.addView(keyBtn("HOME") { onSpecialKey(TerminalKey.HOME) })
        row.addView(keyBtn("END") { onSpecialKey(TerminalKey.END) })
        row.addView(keyBtn("PGUP") { onSpecialKey(TerminalKey.PAGE_UP) })
        row.addView(keyBtn("PGDN") { onSpecialKey(TerminalKey.PAGE_DOWN) })
        row.addView(keyBtn("PASTE") { onPaste() })
        row.addView(keyBtn("A-") { onFontStep(-1.0f) })
        row.addView(keyBtn("A+") { onFontStep(1.0f) })

        addView(row)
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

    private fun refreshModifierVisuals() {
        ctrlBtn.setBackgroundResource(
            if (ctrlArmed) R.drawable.bg_extra_key_active else R.drawable.bg_extra_key
        )
        ctrlBtn.setTextColor(context.getColor(if (ctrlArmed) R.color.accent else R.color.text))
        altBtn.setBackgroundResource(
            if (altArmed) R.drawable.bg_extra_key_active else R.drawable.bg_extra_key
        )
        altBtn.setTextColor(context.getColor(if (altArmed) R.color.accent else R.color.text))
    }

    private fun keyBtn(label: String, onClick: () -> Unit): TextView =
        TextView(context).apply {
            text = label
            typeface = Typeface.MONOSPACE
            textSize = 12f
            gravity = Gravity.CENTER
            setTextColor(context.getColor(R.color.text))
            setBackgroundResource(R.drawable.bg_extra_key)
            minWidth = dp(40f)
            setPadding(dp(10f), dp(7f), dp(10f), dp(7f))
            layoutParams =
                LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                    )
                    .apply { marginEnd = dp(5f) }
            setOnClickListener { onClick() }
        }

    private fun dp(v: Float): Int = (v * resources.displayMetrics.density).roundToInt()
}
