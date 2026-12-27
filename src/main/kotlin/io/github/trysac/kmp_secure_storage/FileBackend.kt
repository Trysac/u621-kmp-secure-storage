package io.github.trysac.kmp_secure_storage

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption

private const val DEFAULT_FILE_ENTRIES = 10_000
private const val RECORD_SUFFIX = ".rec"
private const val TEMP_SUFFIX = ".tmp"

/**
 * Backend that keeps one file per record in [directory].
 *
 * A write goes to a temporary file that is synced and then renamed over the target, so a failed
 * write never damages the previous record. File names are the hex of the name, so names are not
 * secret. New names beyond [maxEntries] are rejected.
 */
public class FileBackend(
    private val directory: Path,
    private val maxEntries: Int = DEFAULT_FILE_ENTRIES,
) : StorageBackend {
    init {
        require(maxEntries > 0) { "maxEntries must be positive" }
        Files.createDirectories(directory)
    }

    @Synchronized
    override fun read(name: String): ByteArray? {
        val file = recordFile(name)
        if (!Files.isRegularFile(file)) {
            return null
        }
        if (Files.size(file) > RecordCodec.MAX_RECORD_BYTES) {
            throw LimitExceededException("stored record is too large")
        }
        return Files.readAllBytes(file)
    }

    @Synchronized
    override fun write(
        name: String,
        bytes: ByteArray,
    ) {
        val target = recordFile(name)
        if (!Files.exists(target) && names().size >= maxEntries) {
            throw LimitExceededException("too many entries")
        }
        val temp = directory.resolve(Hex.encode(name) + TEMP_SUFFIX)
        try {
            Files.write(
                temp,
                bytes,
                StandardOpenOption.CREATE,
                StandardOpenOption.TRUNCATE_EXISTING,
                StandardOpenOption.WRITE,
                StandardOpenOption.SYNC,
            )
            Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE)
        } finally {
            Files.deleteIfExists(temp)
        }
    }

    @Synchronized
    override fun delete(name: String) {
        Files.deleteIfExists(recordFile(name))
    }

    @Synchronized
    override fun names(): Set<String> {
        val result = LinkedHashSet<String>()
        Files.newDirectoryStream(directory, "*$RECORD_SUFFIX").use { entries ->
            for (entry in entries) {
                val hex = entry.fileName.toString().removeSuffix(RECORD_SUFFIX)
                Hex.decode(hex)?.let { result.add(it) }
            }
        }
        return result
    }

    @Synchronized
    override fun clear() {
        Files.newDirectoryStream(directory, "*.{rec,tmp}").use { entries ->
            for (entry in entries) {
                Files.deleteIfExists(entry)
            }
        }
    }

    override fun toString(): String = "FileBackend"

    private fun recordFile(name: String): Path {
        NameRules.check(name)
        return directory.resolve(Hex.encode(name) + RECORD_SUFFIX)
    }
}
