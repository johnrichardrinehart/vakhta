package dev.johnrinehart.vakhta.core

/**
 * Compact RFC 8259 JSON parser and serializer with no external dependencies so
 * [dev.johnrinehart.vakhta.core] compiles and tests identically on JVM and Android.
 */
object MiniJson {
    class ParseException(message: String) : RuntimeException(message)

    fun parse(input: String): Any? {
        val parser = Parser(input)
        val value = parser.parseValue()
        parser.skipWhitespace()
        if (!parser.eof()) {
            throw ParseException("trailing characters at offset ${parser.pos}")
        }
        return value
    }

    @Suppress("UNCHECKED_CAST")
    fun parseObject(input: String): Map<String, Any?> {
        val value = parse(input)
        return value as? Map<String, Any?> ?: throw ParseException("expected JSON object")
    }

    fun stringify(value: Any?): String {
        val sb = StringBuilder()
        writeValue(sb, value)
        return sb.toString()
    }

    private fun writeValue(sb: StringBuilder, value: Any?) {
        when (value) {
            null -> sb.append("null")
            is Boolean -> sb.append(if (value) "true" else "false")
            is Int,
            is Long,
            is Short,
            is Byte -> sb.append(value.toString())
            is Double -> {
                if (value.isNaN() || value.isInfinite()) sb.append("null") else sb.append(value)
            }
            is Float -> {
                if (value.isNaN() || value.isInfinite()) sb.append("null") else sb.append(value)
            }
            is String -> writeString(sb, value)
            is Map<*, *> -> {
                sb.append('{')
                var first = true
                for ((k, v) in value) {
                    if (!first) sb.append(',')
                    first = false
                    writeString(sb, k.toString())
                    sb.append(':')
                    writeValue(sb, v)
                }
                sb.append('}')
            }
            is Iterable<*> -> {
                sb.append('[')
                var first = true
                for (item in value) {
                    if (!first) sb.append(',')
                    first = false
                    writeValue(sb, item)
                }
                sb.append(']')
            }
            else -> writeString(sb, value.toString())
        }
    }

    private fun writeString(sb: StringBuilder, s: String) {
        sb.append('"')
        for (ch in s) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> {
                    val code = ch.code
                    if (code < 0x20) {
                        sb.append("\\u")
                        sb.append(code.toString(16).padStart(4, '0'))
                    } else {
                        sb.append(ch)
                    }
                }
            }
        }
        sb.append('"')
    }

    private class Parser(private val s: String) {
        var pos: Int = 0

        fun eof(): Boolean = pos >= s.length

        fun skipWhitespace() {
            while (pos < s.length) {
                when (s[pos]) {
                    ' ',
                    '\t',
                    '\r',
                    '\n' -> pos++
                    else -> return
                }
            }
        }

        fun parseValue(): Any? {
            skipWhitespace()
            if (eof()) throw ParseException("unexpected end of JSON")
            return when (val ch = s[pos]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> parseLiteral("true", true)
                'f' -> parseLiteral("false", false)
                'n' -> parseLiteral("null", null)
                '-',
                in '0'..'9' -> parseNumber()
                else -> throw ParseException("unexpected character '$ch' at offset $pos")
            }
        }

        private fun parseLiteral(expected: String, result: Any?): Any? {
            if (!s.startsWith(expected, pos)) {
                throw ParseException("expected '$expected' at offset $pos")
            }
            pos += expected.length
            return result
        }

        private fun parseObject(): Map<String, Any?> {
            pos++ // '{'
            skipWhitespace()
            val out = LinkedHashMap<String, Any?>()
            if (!eof() && s[pos] == '}') {
                pos++
                return out
            }
            while (true) {
                skipWhitespace()
                if (eof() || s[pos] != '"') {
                    throw ParseException("expected object key at offset $pos")
                }
                val key = parseString()
                skipWhitespace()
                if (eof() || s[pos] != ':') {
                    throw ParseException("expected ':' after key at offset $pos")
                }
                pos++
                out[key] = parseValue()
                skipWhitespace()
                if (eof()) throw ParseException("unterminated object")
                when (s[pos]) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return out
                    }
                    else -> throw ParseException("expected ',' or '}' at offset $pos")
                }
            }
        }

        private fun parseArray(): List<Any?> {
            pos++ // '['
            skipWhitespace()
            val out = ArrayList<Any?>()
            if (!eof() && s[pos] == ']') {
                pos++
                return out
            }
            while (true) {
                out.add(parseValue())
                skipWhitespace()
                if (eof()) throw ParseException("unterminated array")
                when (s[pos]) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return out
                    }
                    else -> throw ParseException("expected ',' or ']' at offset $pos")
                }
            }
        }

        private fun parseString(): String {
            pos++ // '"'
            val sb = StringBuilder()
            while (pos < s.length) {
                val ch = s[pos++]
                when {
                    ch == '"' -> return sb.toString()
                    ch == '\\' -> {
                        if (pos >= s.length) throw ParseException("unterminated escape")
                        when (val esc = s[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > s.length) {
                                    throw ParseException("truncated unicode escape")
                                }
                                val hex = s.substring(pos, pos + 4)
                                pos += 4
                                val code =
                                    hex.toIntOrNull(16)
                                        ?: throw ParseException("invalid unicode escape \\u$hex")
                                sb.append(code.toChar())
                            }
                            else -> throw ParseException("unknown escape '\\$esc'")
                        }
                    }
                    ch.code < 0x20 -> throw ParseException("unescaped control char in string")
                    else -> sb.append(ch)
                }
            }
            throw ParseException("unterminated string")
        }

        private fun parseNumber(): Number {
            val start = pos
            if (s[pos] == '-') pos++
            if (eof()) throw ParseException("truncated number")
            if (s[pos] == '0') {
                pos++
            } else if (s[pos] in '1'..'9') {
                while (!eof() && s[pos] in '0'..'9') pos++
            } else {
                throw ParseException("invalid number at offset $pos")
            }
            var isFloat = false
            if (!eof() && s[pos] == '.') {
                isFloat = true
                pos++
                if (eof() || s[pos] !in '0'..'9') {
                    throw ParseException("invalid fraction at offset $pos")
                }
                while (!eof() && s[pos] in '0'..'9') pos++
            }
            if (!eof() && (s[pos] == 'e' || s[pos] == 'E')) {
                isFloat = true
                pos++
                if (!eof() && (s[pos] == '+' || s[pos] == '-')) pos++
                if (eof() || s[pos] !in '0'..'9') {
                    throw ParseException("invalid exponent at offset $pos")
                }
                while (!eof() && s[pos] in '0'..'9') pos++
            }
            val token = s.substring(start, pos)
            return if (isFloat) {
                token.toDoubleOrNull() ?: throw ParseException("bad float: $token")
            } else {
                token.toLongOrNull()
                    ?: token.toDoubleOrNull()
                    ?: throw ParseException("bad int: $token")
            }
        }
    }
}

internal fun Map<String, Any?>.str(key: String): String? = this[key] as? String

internal fun Map<String, Any?>.bool(key: String, default: Boolean = false): Boolean =
    (this[key] as? Boolean) ?: default

internal fun Map<String, Any?>.long(key: String): Long? = (this[key] as? Number)?.toLong()

@Suppress("UNCHECKED_CAST")
internal fun Map<String, Any?>.obj(key: String): Map<String, Any?>? =
    this[key] as? Map<String, Any?>

internal fun Map<String, Any?>.stringList(key: String): List<String>? {
    val raw = this[key] as? List<*> ?: return null
    return raw.mapNotNull { it as? String }
}
