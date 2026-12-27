package io.github.trysac.kmp_secure_storage

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import javax.crypto.SecretKey

private class FailingBackend(
    private val inner: StorageBackend,
    private var writesLeft: Int,
) : StorageBackend by inner {
    override fun write(
        name: String,
        bytes: ByteArray,
    ) {
        check(writesLeft > 0) { "disk full" }
        writesLeft -= 1
        inner.write(name, bytes)
    }
}

/** Tests of [SecureStorage] behaviour. */
class SecureStorageTest {
    private val backend = InMemoryBackend()
    private val keys = InMemoryKeyProvider()
    private val storage = SecureStorage(backend, keys)
    private val value = "s3cr3t-value".toByteArray()

    private fun record(name: String): ByteArray = requireNotNull(backend.read(name))

    @Test
    fun `puts and gets a value and a missing name returns null`() {
        storage.put("a", value)
        assertArrayEquals(value, storage.get("a"))
        assertNull(storage.get("missing"))
    }

    @Test
    fun `remove names and clear work`() {
        storage.put("a", value)
        storage.put("b", value)
        assertEquals(setOf("a", "b"), storage.names())
        storage.remove("a")
        assertNull(storage.get("a"))
        assertEquals(setOf("b"), storage.names())
        storage.clear()
        assertTrue(storage.names().isEmpty())
    }

    @Test
    fun `writing the same value twice gives different bytes`() {
        storage.put("a", value)
        val first = record("a")
        storage.put("a", value)
        val second = record("a")
        assertFalse(first.contentEquals(second))
        assertEquals(first.size, second.size)
    }

    @Test
    fun `a record has the format byte and the key id and a 12 byte nonce and a tag`() {
        storage.put("a", value)
        val stored = record("a")
        val id = keys.currentKeyId()
        assertEquals(1.toByte(), stored[0])
        assertEquals(id.length, stored[1].toInt())
        assertEquals(id, String(stored, 2, id.length, Charsets.ISO_8859_1))
        assertEquals(2 + id.length + 12 + value.size + 16, stored.size)
        assertFalse(String(stored, Charsets.ISO_8859_1).contains("s3cr3t-value"))
    }

    @Test
    fun `moving the bytes of a to the name b throws TamperedException`() {
        storage.put("a", value)
        backend.write("b", record("a"))
        assertThrows<TamperedException> { storage.get("b") }
        assertArrayEquals(value, storage.get("a"))
    }

    @Test
    fun `changing any single byte of a stored record throws TamperedException`() {
        storage.put("a", value)
        val original = record("a")
        for (position in original.indices) {
            val changed = original.copyOf()
            changed[position] = (changed[position].toInt() xor 1).toByte()
            backend.write("a", changed)
            assertThrows<TamperedException>("position $position") { storage.get("a") }
        }
        backend.write("a", original)
        assertArrayEquals(value, storage.get("a"))
    }

    @Test
    fun `an unknown format throws UnsupportedFormatException`() {
        storage.put("a", value)
        val changed = record("a")
        changed[0] = 0x7f
        backend.write("a", changed)
        val error = assertThrows<UnsupportedFormatException> { storage.get("a") }
        assertEquals("unsupported_format", error.code)
    }

    @Test
    fun `malformed records throw TamperedException`() {
        val bad =
            listOf(
                byteArrayOf(),
                byteArrayOf(1),
                byteArrayOf(1, 0) + ByteArray(40),
                byteArrayOf(1, 9) + ByteArray(10),
                ByteArray(70_000) { 1 },
            )
        for (bytes in bad) {
            backend.write("a", bytes)
            assertThrows<TamperedException> { storage.get("a") }
        }
    }

    @Test
    fun `a stopped key rotation keeps every record readable`() {
        val names = listOf("a", "b", "c", "d", "e")
        for (name in names) {
            storage.put(name, name.toByteArray())
        }
        val oldId = keys.currentKeyId()
        val stopping = SecureStorage(FailingBackend(backend, 2), keys)
        assertThrows<IllegalStateException> { stopping.rotateKey() }
        for (name in names) {
            assertArrayEquals(name.toByteArray(), storage.get(name))
        }
        val newId = storage.rotateKey()
        assertEquals(newId, keys.currentKeyId())
        for (name in names) {
            assertArrayEquals(name.toByteArray(), storage.get(name))
            assertEquals(newId, String(record(name), 2, newId.length, Charsets.ISO_8859_1))
        }
        assertFalse(oldId == newId)
    }

    @Test
    fun `rotation with a corrupt record fails and keeps good records readable`() {
        storage.put("a", value)
        storage.put("b", value)
        val bad = record("b")
        bad[bad.size - 1] = (bad[bad.size - 1].toInt() xor 1).toByte()
        backend.write("b", bad)
        assertThrows<TamperedException> { storage.rotateKey() }
        assertArrayEquals(value, storage.get("a"))
    }

    @Test
    fun `rotation on a provider without keys creates the first key`() {
        val fresh = SecureStorage(InMemoryBackend(), InMemoryKeyProvider(createInitialKey = false))
        assertThrows<KeyUnavailableException> { fresh.put("a", value) }
        assertEquals("00000001", fresh.rotateKey())
        fresh.put("a", value)
        assertArrayEquals(value, fresh.get("a"))
    }

    @Test
    fun `a lost key gives KeyUnavailableException and never an empty value`() {
        storage.put("a", value)
        keys.lose()
        assertThrows<KeyUnavailableException> { storage.get("a") }
        assertThrows<KeyUnavailableException> { storage.put("b", value) }
    }

    @Test
    fun `a provider that cannot return its current key gives KeyUnavailableException`() {
        val broken =
            object : KeyProvider {
                override fun currentKeyId(): String = "x"

                override fun key(id: String): SecretKey? = null

                override fun rotate(): String = "x"
            }
        val other = SecureStorage(InMemoryBackend(), broken)
        assertThrows<KeyUnavailableException> { other.put("a", value) }
        assertThrows<KeyUnavailableException> { other.rotateKey() }
    }

    @Test
    fun `rejects invalid names and too large values`() {
        assertThrows<StorageException> { storage.put("", value) }
        assertThrows<StorageException> { storage.get("x".repeat(101)) }
        assertThrows<StorageException> { storage.remove("") }
        val error = assertThrows<LimitExceededException> { storage.put("a", ByteArray(65_537)) }
        assertEquals("limit_exceeded", error.code)
        storage.put("a", ByteArray(65_536))
        assertEquals(65_536, storage.get("a")?.size)
    }

    @Test
    fun `toString and exception messages never contain a value or a key`() {
        storage.put("a", value)
        val key = requireNotNull(keys.key(keys.currentKeyId()))
        val keyHex = key.encoded.joinToString("") { "%02x".format(it) }
        backend.write("b", record("a"))
        val errors = mutableListOf<Throwable>()
        errors += assertThrows<TamperedException> { storage.get("b") }
        errors += assertThrows<StorageException> { storage.put("", value) }
        errors += assertThrows<LimitExceededException> { storage.put("a", ByteArray(70_000)) }
        errors += UnsupportedFormatException()
        keys.lose()
        errors += assertThrows<KeyUnavailableException> { storage.get("a") }
        val texts = errors.map { it.toString() } + errors.map { it.message.orEmpty() }
        val objects = listOf(storage.toString(), backend.toString(), keys.toString())
        for (text in texts + objects) {
            assertFalse(text.contains("s3cr3t-value"), text)
            assertFalse(text.contains(keyHex), text)
            assertTrue(text.length <= 200, text)
        }
    }
}
