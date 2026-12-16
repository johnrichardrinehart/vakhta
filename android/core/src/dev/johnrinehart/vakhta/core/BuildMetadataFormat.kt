package dev.johnrinehart.vakhta.core

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

data class BuildInfoSnapshot(
    val versionName: String,
    val versionCode: Int,
    val gitShortRev: String,
    val gitFullRev: String,
    val gitDirty: Boolean,
    val commitTimestampUtc: String,
    val minSdk: Int,
    val targetSdk: Int,
    val compileSdk: String,
    val hardwareSummary: String? = null,
) {
    fun compactTooltipText(): String {
        val rev =
            if (gitDirty && !gitShortRev.endsWith("-dirty")) "$gitShortRev-dirty" else gitShortRev
        return "vakhta $versionName ($versionCode) · $rev · $commitTimestampUtc"
    }

    fun detailedTooltipText(localZone: ZoneId = ZoneId.systemDefault()): String {
        val rev =
            if (gitDirty && !gitShortRev.endsWith("-dirty")) "$gitShortRev-dirty" else gitShortRev
        val localTime = formatLocalTime(commitTimestampUtc, localZone)
        val lines = ArrayList<String>(7)
        lines.add("vakhta $versionName (build $versionCode)")
        lines.add("commit: $rev")
        if (gitFullRev.isNotBlank() && gitFullRev != gitShortRev && gitFullRev != "unknown") {
            lines.add("sha:    ${gitFullRev.take(16)}…")
        }
        lines.add("built:  $commitTimestampUtc")
        if (localTime != null) {
            lines.add("local:  $localTime")
        }
        lines.add("sdk:    min $minSdk · target $targetSdk · compile $compileSdk")
        if (!hardwareSummary.isNullOrBlank()) {
            lines.add("hw key: $hardwareSummary")
        }
        return lines.joinToString("\n")
    }

    companion object {
        private val LOCAL_FMT: DateTimeFormatter =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss z (XXX)")

        fun formatLocalTime(utcIso: String, zone: ZoneId): String? {
            return try {
                val instant = Instant.parse(utcIso)
                LOCAL_FMT.withZone(zone).format(instant)
            } catch (_: Throwable) {
                null
            }
        }
    }
}
