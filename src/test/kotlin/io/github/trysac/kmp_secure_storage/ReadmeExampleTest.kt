package io.github.trysac.kmp_secure_storage

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path

/** Runs the README examples as written. */
class ReadmeExampleTest {
    @Test
    fun `the in-memory example runs`() {
        val storage = SecureStorage(InMemoryBackend(), InMemoryKeyProvider())
        storage.put("token", "abc".toByteArray())
        assertEquals("abc", String(requireNotNull(storage.get("token"))))
    }

    @Test
    fun `the file example runs`(
        @TempDir dir: Path,
    ) {
        val keys = Pkcs12KeyProvider(dir.resolve("keys.p12"), "changeit".toCharArray())
        val storage = SecureStorage(FileBackend(dir.resolve("secrets")), keys)
        storage.rotateKey()
        storage.put("token", "abc".toByteArray())
        storage.rotateKey()
        assertEquals("abc", String(requireNotNull(storage.get("token"))))
    }
}
