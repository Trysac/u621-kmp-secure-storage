package io.github.trysac.kmp_secure_storage

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path

/** Tests of the storage backends. */
class BackendTest {
    private fun files(dir: Path): List<String> =
        Files.list(dir).use { stream -> stream.map { it.fileName.toString() }.toList() }

    @Test
    fun `in-memory backend copies bytes and enforces its limit`() {
        val backend = InMemoryBackend(maxEntries = 1)
        val bytes = byteArrayOf(1, 2)
        backend.write("a", bytes)
        bytes[0] = 9
        val read = requireNotNull(backend.read("a"))
        assertArrayEquals(byteArrayOf(1, 2), read)
        read[0] = 8
        assertArrayEquals(byteArrayOf(1, 2), backend.read("a"))
        backend.write("a", byteArrayOf(3))
        assertThrows<LimitExceededException> { backend.write("b", byteArrayOf(1)) }
        backend.delete("a")
        assertTrue(backend.names().isEmpty())
        assertThrows<IllegalArgumentException> { InMemoryBackend(0) }
    }

    @Test
    fun `file backend writes reads lists and deletes`(
        @TempDir dir: Path,
    ) {
        val backend = FileBackend(dir.resolve("nested"))
        assertNull(backend.read("a"))
        backend.write("a", byteArrayOf(1))
        backend.write("a", byteArrayOf(2, 3))
        backend.write("ключ", byteArrayOf(4))
        assertArrayEquals(byteArrayOf(2, 3), backend.read("a"))
        assertEquals(setOf("a", "ключ"), backend.names())
        assertTrue(files(dir.resolve("nested")).all { it.endsWith(".rec") })
        backend.delete("a")
        backend.delete("a")
        assertNull(backend.read("a"))
        backend.clear()
        assertTrue(backend.names().isEmpty())
        assertEquals("FileBackend", backend.toString())
    }

    @Test
    fun `file backend ignores foreign files and clear removes temporary files`(
        @TempDir dir: Path,
    ) {
        val backend = FileBackend(dir)
        backend.write("a", byteArrayOf(1))
        for (foreign in listOf("notes.txt", "zz.rec", ".rec", "AB.rec", "ff.rec")) {
            Files.write(dir.resolve(foreign), ByteArray(1))
        }
        Files.write(dir.resolve("6161.tmp"), ByteArray(1))
        assertEquals(setOf("a"), backend.names())
        backend.clear()
        assertFalse(Files.exists(dir.resolve("6161.tmp")))
        assertTrue(Files.exists(dir.resolve("notes.txt")))
    }

    @Test
    fun `file backend limits entries names and record size`(
        @TempDir dir: Path,
    ) {
        val backend = FileBackend(dir, maxEntries = 1)
        backend.write("a", byteArrayOf(1))
        backend.write("a", byteArrayOf(2))
        assertThrows<LimitExceededException> { backend.write("b", byteArrayOf(1)) }
        assertThrows<StorageException> { backend.write("", byteArrayOf(1)) }
        assertThrows<StorageException> { backend.read("x".repeat(101)) }
        Files.write(dir.resolve(Hex.encode("big") + ".rec"), ByteArray(70_000))
        assertThrows<LimitExceededException> { backend.read("big") }
        assertThrows<IllegalArgumentException> { FileBackend(dir, 0) }
    }

    @Test
    fun `a failed rename leaves no temporary file`(
        @TempDir dir: Path,
    ) {
        val backend = FileBackend(dir)
        val blocked = dir.resolve(Hex.encode("a") + ".rec")
        Files.createDirectories(blocked.resolve("inner"))
        assertThrows<IOException> { backend.write("a", byteArrayOf(1)) }
        assertFalse(files(dir).any { it.endsWith(".tmp") })
    }

    @Test
    fun `secure storage on a file backend persists between instances`(
        @TempDir dir: Path,
    ) {
        val keys = InMemoryKeyProvider()
        SecureStorage(FileBackend(dir), keys).put("a", "s3cr3t-value".toByteArray())
        val again = SecureStorage(FileBackend(dir), keys)
        assertEquals("s3cr3t-value", String(requireNotNull(again.get("a"))))
        val raw = Files.readAllBytes(dir.resolve(Hex.encode("a") + ".rec"))
        assertFalse(String(raw, Charsets.ISO_8859_1).contains("s3cr3t-value"))
    }
}
