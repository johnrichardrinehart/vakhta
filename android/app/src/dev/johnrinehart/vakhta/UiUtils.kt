package dev.johnrinehart.vakhta

import android.content.Context
import android.view.View
import kotlin.math.roundToInt

internal fun Context.dp(v: Float): Int = (v * resources.displayMetrics.density).roundToInt()

internal fun View.dp(v: Float): Int = context.dp(v)
