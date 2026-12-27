package io.github.trysac.kmp_secure_storage

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

/** Tests of the hex helper. */
class HexTest {
    @Test
    fun `encodes and decodes`() {
        assertEquals("6162", Hex.encode("ab"))
        assertEquals("ab", Hex.decode("6162"))
        assertEquals("ключ", Hex.decode(Hex.encode("ключ")))
    }

    @Test
    fun `rejects non canonical input`() {
        for (bad in listOf("", "abc", "zz", "AB", "ff", "+1", "6162 ")) {
            assertNull(Hex.decode(bad), bad)
        }
    }
}

/** Tests of the name rules. */
class NameRulesTest {
    @Test
    fun `accepts 1 to 100 bytes`() {
        NameRules.check("a")
        NameRules.check("a".repeat(100))
    }

    @Test
    fun `rejects empty and long names`() {
        for (bad in listOf("", "a".repeat(101), "я".repeat(51))) {
            val error = assertThrows<StorageException> { NameRules.check(bad) }
            assertEquals("invalid_name", error.code)
        }
    }
}
