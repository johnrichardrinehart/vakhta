package dev.johnrinehart.vakhta.core

enum class TerminalKey {
    ENTER,
    BACKSPACE,
    TAB,
    ESCAPE,
    UP,
    DOWN,
    LEFT,
    RIGHT,
    HOME,
    END,
    PAGE_UP,
    PAGE_DOWN,
    DELETE,
}

/**
 * Translates logical terminal keys, character input, sticky Ctrl/Alt modifiers, and clipboard paste
 * into xterm/VT100 byte sequences.
 */
object KeyEncoder {
    fun encodeSpecial(
        key: TerminalKey,
        applicationCursorKeys: Boolean = false,
        ctrl: Boolean = false,
        alt: Boolean = false,
    ): String {
        val base =
            when (key) {
                TerminalKey.ENTER -> "\r"
                TerminalKey.BACKSPACE -> "\u007F"
                TerminalKey.TAB -> "\t"
                TerminalKey.ESCAPE -> "\u001B"
                TerminalKey.UP -> if (applicationCursorKeys) "\u001BOA" else "\u001B[A"
                TerminalKey.DOWN -> if (applicationCursorKeys) "\u001BOB" else "\u001B[B"
                TerminalKey.RIGHT -> if (applicationCursorKeys) "\u001BOC" else "\u001B[C"
                TerminalKey.LEFT -> if (applicationCursorKeys) "\u001BOD" else "\u001B[D"
                TerminalKey.HOME -> if (applicationCursorKeys) "\u001BOH" else "\u001B[H"
                TerminalKey.END -> if (applicationCursorKeys) "\u001BOF" else "\u001B[F"
                TerminalKey.PAGE_UP -> "\u001B[5~"
                TerminalKey.PAGE_DOWN -> "\u001B[6~"
                TerminalKey.DELETE -> "\u001B[3~"
            }
        if (ctrl && key == TerminalKey.LEFT) return "\u001B[1;5D"
        if (ctrl && key == TerminalKey.RIGHT) return "\u001B[1;5C"
        if (ctrl && key == TerminalKey.UP) return "\u001B[1;5A"
        if (ctrl && key == TerminalKey.DOWN) return "\u001B[1;5B"
        return if (alt && !base.startsWith("\u001B")) "\u001B$base" else base
    }

    fun encodeText(text: String, ctrl: Boolean = false, alt: Boolean = false): String {
        if (text.isEmpty()) return ""
        if (!ctrl && !alt) {
            return text.replace("\r\n", "\r").replace('\n', '\r')
        }
        val first = text[0]
        val modified =
            if (ctrl) {
                encodeCtrlChar(first) ?: first.toString()
            } else {
                first.toString()
            }
        val prefixed = if (alt) "\u001B$modified" else modified
        return if (text.length > 1) {
            prefixed + text.substring(1).replace("\r\n", "\r").replace('\n', '\r')
        } else {
            prefixed
        }
    }

    fun encodeCtrlChar(ch: Char): String? {
        val upper = ch.uppercaseChar()
        return when {
            upper in 'A'..'Z' -> (upper.code - 64).toChar().toString()
            ch == '@' || ch == ' ' -> "\u0000"
            ch == '[' -> "\u001B"
            ch == '\\' -> "\u001C"
            ch == ']' -> "\u001D"
            ch == '^' -> "\u001E"
            ch == '_' -> "\u001F"
            else -> null
        }
    }

    fun encodePaste(text: String, bracketedPasteMode: Boolean): String {
        val normalized = text.replace("\r\n", "\r").replace('\n', '\r')
        return if (bracketedPasteMode) {
            "\u001B[200~$normalized\u001B[201~"
        } else {
            normalized
        }
    }
}
