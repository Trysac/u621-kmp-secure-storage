package io.github.trysac.kmp_secure_storage

import net.jqwik.api.ForAll
import net.jqwik.api.Property
import net.jqwik.api.constraints.AlphaChars
import net.jqwik.api.constraints.IntRange
import net.jqwik.api.constraints.NumericChars
import net.jqwik.api.constraints.Size
import net.jqwik.api.constraints.StringLength
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue

/** Property tests of the hex helper. */
class HexProperties {
    @Property(tries = 100)
    fun decodeInvertsEncode(
        @ForAll @AlphaChars @NumericChars @StringLength(min = 1, max = 50) text: String,
    ) {
        assertEquals(text, Hex.decode(Hex.encode(text)))
    }
}

/** Property tests of [SecureStorage]. */
class StorageProperties {
    @Property(tries = 100)
    fun roundTrips(
        @ForAll @AlphaChars @StringLength(min = 1, max = 40) name: String,
        @ForAll @Size(max = 300) value: ByteArray,
    ) {
        val storage = SecureStorage(InMemoryBackend(), InMemoryKeyProvider())
        storage.put(name, value)
        assertArrayEquals(value, storage.get(name))
        assertEquals(setOf(name), storage.names())
    }

    @Property(tries = 100)
    fun sameValueWrittenTwiceDiffers(
        @ForAll @Size(max = 100) value: ByteArray,
    ) {
        val backend = InMemoryBackend()
        val storage = SecureStorage(backend, InMemoryKeyProvider())
        storage.put("n", value)
        val first = requireNotNull(backend.read("n"))
        storage.put("n", value)
        assertFalse(first.contentEquals(requireNotNull(backend.read("n"))))
    }

    @Property(tries = 200)
    fun anyChangedByteIsDetected(
        @ForAll @Size(max = 100) value: ByteArray,
        @ForAll @IntRange(min = 0, max = 100_000) position: Int,
        @ForAll @IntRange(min = 1, max = 255) mask: Int,
    ) {
        val backend = InMemoryBackend()
        val storage = SecureStorage(backend, InMemoryKeyProvider())
        storage.put("n", value)
        val record = requireNotNull(backend.read("n"))
        val index = position % record.size
        record[index] = (record[index].toInt() xor mask).toByte()
        backend.write("n", record)
        val failed =
            try {
                storage.get("n")
                false
            } catch (e: TamperedException) {
                e.code.isNotEmpty()
            }
        assertTrue(failed)
    }
}
