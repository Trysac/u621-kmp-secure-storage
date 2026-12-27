package io.github.trysac.kmp_secure_storage

/** Lower-case hexadecimal helpers; file names of [FileBackend] are the hex of the record name. */
internal object Hex {
    private const val RADIX = 16
    private const val DIGITS_PER_BYTE = 2

    fun encode(text: String): String {
        val bytes = text.toByteArray(Charsets.UTF_8)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    /** Returns the text for [hex], or null when [hex] is not canonical lower-case hex of valid UTF-8. */
    fun decode(hex: String): String? {
        val valid = hex.isNotEmpty() && hex.length % DIGITS_PER_BYTE == 0 && hex.all { isLowerHex(it) }
        if (!valid) {
            return null
        }
        val bytes = ByteArray(hex.length / DIGITS_PER_BYTE) { byteAt(hex, it) }
        val text = String(bytes, Charsets.UTF_8)
        return text.takeIf { it.toByteArray(Charsets.UTF_8).contentEquals(bytes) }
    }

    private fun byteAt(
        hex: String,
        index: Int,
    ): Byte {
        val start = index * DIGITS_PER_BYTE
        return hex.substring(start, start + DIGITS_PER_BYTE).toInt(RADIX).toByte()
    }

    private fun isLowerHex(c: Char): Boolean = c in '0'..'9' || c in 'a'..'f'
}

/** Rules for record names, shared by [SecureStorage] and the backends. */
internal object NameRules {
    const val MAX_NAME_BYTES = 100

    fun check(name: String) {
        val size = name.toByteArray(Charsets.UTF_8).size
        if (size !in 1..MAX_NAME_BYTES) {
            throw StorageException("invalid_name", "name must be 1 to 100 UTF-8 bytes")
        }
    }
}
