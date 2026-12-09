package dev.johnrinehart.vakhta.core

data class SseEvent(
    val event: String,
    val data: String,
    val id: String? = null,
)

/**
 * Incremental WHATWG Server-Sent Events parser. Feed lines or arbitrary text chunks and receive
 * complete [SseEvent] dispatches.
 */
class SseParser(private val onEvent: (SseEvent) -> Unit) {
    private val pending = StringBuilder()
    private var currentEvent: String = "message"
    private var currentId: String? = null
    private val dataLines = ArrayList<String>()

    fun feed(chunk: String) {
        pending.append(chunk)
        var start = 0
        while (start < pending.length) {
            val nl = pending.indexOf('\n', start)
            if (nl < 0) break
            var end = nl
            if (end > start && pending[end - 1] == '\r') {
                end--
            }
            val line = pending.substring(start, end)
            processLine(line)
            start = nl + 1
        }
        if (start > 0) {
            pending.delete(0, start)
        }
    }

    fun feedLine(rawLine: String) {
        processLine(rawLine.trimEnd('\r'))
    }

    fun finish() {
        if (pending.isNotEmpty()) {
            processLine(pending.toString().trimEnd('\r'))
            pending.clear()
        }
        dispatchIfPresent()
    }

    private fun processLine(line: String) {
        if (line.isEmpty()) {
            dispatchIfPresent()
            return
        }
        if (line.startsWith(':')) {
            return
        }
        val colon = line.indexOf(':')
        val field: String
        val value: String
        if (colon < 0) {
            field = line
            value = ""
        } else {
            field = line.substring(0, colon)
            val after = line.substring(colon + 1)
            value = if (after.startsWith(" ")) after.substring(1) else after
        }
        when (field) {
            "event" -> currentEvent = value
            "data" -> dataLines.add(value)
            "id" -> if (!value.contains('\u0000')) currentId = value
        }
    }

    private fun dispatchIfPresent() {
        if (dataLines.isNotEmpty()) {
            val eventName = currentEvent.ifEmpty { "message" }
            onEvent(
                SseEvent(event = eventName, data = dataLines.joinToString("\n"), id = currentId)
            )
            dataLines.clear()
        }
        currentEvent = "message"
    }
}
