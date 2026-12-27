package io.github.trysac.kmp_secure_storage

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

/** Tests of the key providers. */
class KeyProviderTest {
    private val password = "changeit"

    @Test
    fun `in-memory provider creates rotates and loses keys`() {
        val keys = InMemoryKeyProvider()
        val first = keys.currentKeyId()
        val second = keys.rotate()
        assertNotEquals(first, second)
        assertEquals(second, keys.currentKeyId())
        assertNotEquals(
            requireNotNull(keys.key(first)).encoded.toList(),
            requireNotNull(keys.key(second)).encoded.toList(),
        )
        assertNull(keys.key("nope"))
        keys.lose()
        assertThrows<KeyUnavailableException> { keys.currentKeyId() }
        assertNull(keys.key(first))
        assertEquals("00000003", keys.rotate())
    }

    @Test
    fun `in-memory provider caps the number of keys`() {
        val keys = InMemoryKeyProvider()
        repeat(255) { keys.rotate() }
        val error = assertThrows<LimitExceededException> { keys.rotate() }
        assertEquals("limit_exceeded", error.code)
    }

    @Test
    fun `pkcs12 keys survive a restart and old keys stay`(
        @TempDir dir: Path,
    ) {
        val path = dir.resolve("keys.p12")
        val first = Pkcs12KeyProvider(path, password.toCharArray())
        assertThrows<KeyUnavailableException> { first.currentKeyId() }
        val one = first.rotate()
        val two = first.rotate()
        val reopened = Pkcs12KeyProvider(path, password.toCharArray())
        assertEquals(two, reopened.currentKeyId())
        assertArrayEquals(requireNotNull(first.key(one)).encoded, requireNotNull(reopened.key(one)).encoded)
        assertEquals("AES", requireNotNull(reopened.key(two)).algorithm)
        assertNull(reopened.key("unknown"))
        assertNull(reopened.key(one.uppercase() + "x"))
        assertEquals("Pkcs12KeyProvider", reopened.toString())
    }

    @Test
    fun `pkcs12 with a wrong password or a corrupt file gives KeyUnavailableException`(
        @TempDir dir: Path,
    ) {
        val path = dir.resolve("keys.p12")
        Pkcs12KeyProvider(path, password.toCharArray()).rotate()
        assertThrows<KeyUnavailableException> { Pkcs12KeyProvider(path, "wrong".toCharArray()) }
        val garbage = dir.resolve("garbage.p12")
        Files.write(garbage, ByteArray(64) { 7 })
        assertThrows<KeyUnavailableException> { Pkcs12KeyProvider(garbage, password.toCharArray()) }
    }

    @Test
    fun `pkcs12 rolls back a key that cannot be saved`(
        @TempDir dir: Path,
    ) {
        val blocker = dir.resolve("blocker")
        Files.write(blocker, ByteArray(1))
        val keys = Pkcs12KeyProvider(blocker.resolve("keys.p12"), password.toCharArray())
        assertThrows<KeyUnavailableException> { keys.rotate() }
        assertThrows<KeyUnavailableException> { keys.currentKeyId() }
    }

    @Test
    fun `pkcs12 and file backend keep secrets across restarts`(
        @TempDir dir: Path,
    ) {
        val keyFile = dir.resolve("keys.p12")
        val data = dir.resolve("data")
        val storage = SecureStorage(FileBackend(data), Pkcs12KeyProvider(keyFile, password.toCharArray()))
        storage.rotateKey()
        storage.put("token", "s3cr3t-value".toByteArray())
        storage.rotateKey()
        val again = SecureStorage(FileBackend(data), Pkcs12KeyProvider(keyFile, password.toCharArray()))
        assertEquals("s3cr3t-value", String(requireNotNull(again.get("token"))))
        Files.delete(keyFile)
        val lost = SecureStorage(FileBackend(data), Pkcs12KeyProvider(keyFile, password.toCharArray()))
        assertThrows<KeyUnavailableException> { lost.get("token") }
    }
}
