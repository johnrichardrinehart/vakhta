package dev.johnrinehart.vakhta.core

import kotlin.math.ceil
import kotlin.math.floor
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt

/**
 * Pure coordinate math mapping Android `ScrollCaptureCallback` `captureArea` rectangles (relative
 * to the initial viewport at capture start) onto continuous terminal document coordinates.
 *
 * Document vertical coordinate space (`docY`):
 * - `docY = 0` is the top edge above the oldest scrollback row's top padding.
 * - Row `absRow` (`0 <= absRow < totalRows`) occupies
 *   `[padV + absRow * cellHeight, padV + (absRow + 1) * cellHeight)`.
 * - When pinned to the live bottom (`initialScrollOffsetPx == 0`), the viewport top is at
 *   `docY = scrollbackRows * cellHeight`.
 * - When scrolled all the way up (`initialScrollOffsetPx == maxScrollPx`), the viewport top is at
 *   `docY = 0`.
 */
data class ScrollCaptureGeometry(
    val viewportWidth: Int,
    val viewportHeight: Int,
    val scrollbackRows: Int,
    val gridRows: Int,
    val padV: Int,
    val cellHeight: Float,
    val initialScrollOffsetPx: Float,
) {
    val totalRows: Int = scrollbackRows + gridRows

    val maxScrollPx: Float = (scrollbackRows * cellHeight).coerceAtLeast(0f)

    val clampedScrollOffsetPx: Float = initialScrollOffsetPx.coerceIn(0f, maxScrollPx)

    val initialViewportTopDocY: Float = (scrollbackRows * cellHeight) - clampedScrollOffsetPx

    val contentHeightPx: Int =
        max(
            ceil((maxScrollPx + viewportHeight).toDouble()).toInt(),
            ceil((padV * 2 + totalRows * cellHeight).toDouble()).toInt(),
        )

    /** Minimum captureArea Y (inclusive) that still overlaps the document. */
    val minRelY: Int = -floor(initialViewportTopDocY.toDouble()).toInt()

    /** Maximum captureArea Y (exclusive) that still overlaps the document. */
    val maxRelY: Int = contentHeightPx - initialViewportTopDocY.roundToInt()

    val isScrollable: Boolean
        get() = scrollbackRows > 0 && viewportWidth > 0 && viewportHeight > 0 && cellHeight > 0f

    data class CaptureSlice(
        val left: Int,
        val top: Int,
        val right: Int,
        val bottom: Int,
        val docTopPx: Float,
        val firstRow: Int,
        val lastRow: Int,
    ) {
        val width: Int
            get() = right - left

        val height: Int
            get() = bottom - top
    }

    /**
     * Clamps a ScrollCapture `captureArea` (in initial-viewport-relative coordinates) to the
     * available terminal document bounds, returning null when no pixels are available.
     */
    fun clampCaptureArea(reqLeft: Int, reqTop: Int, reqRight: Int, reqBottom: Int): CaptureSlice? {
        if (viewportWidth <= 0 || viewportHeight <= 0 || totalRows <= 0 || cellHeight <= 0f) {
            return null
        }
        val left = max(0, reqLeft)
        val right = min(viewportWidth, reqRight)
        if (right <= left) return null

        val top = max(minRelY, reqTop)
        val bottom = min(maxRelY, reqBottom)
        if (bottom <= top) return null

        val docTopPx = initialViewportTopDocY + top
        val docBottomPx = initialViewportTopDocY + bottom
        val firstRow = floor(((docTopPx - padV) / cellHeight).toDouble()).toInt().coerceAtLeast(0)
        val lastRow =
            floor(((docBottomPx - padV - 0.001f) / cellHeight).toDouble())
                .toInt()
                .coerceAtMost(totalRows - 1)

        return CaptureSlice(
            left = left,
            top = top,
            right = right,
            bottom = bottom,
            docTopPx = docTopPx,
            firstRow = firstRow,
            lastRow = lastRow,
        )
    }
}
