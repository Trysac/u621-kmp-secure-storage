package io.github.trysac.kmp_secure_storage

private const val DEFAULT_MEMORY_ENTRIES = 1_024

/** Backend that keeps records in memory; meant for tests. Rejects writes of new names beyond [maxEntries]. */
public class InMemoryBackend(
    private val maxEntries: Int = DEFAULT_MEMORY_ENTRIES,
) : StorageBackend {
    private val records = LinkedHashMap<String, ByteArray>()

    init {
        require(maxEntries > 0) { "maxEntries must be positive" }
    }

    @Synchronized
    override fun read(name: String): ByteArray? = records[name]?.copyOf()

    @Synchronized
    override fun write(
        name: String,
        bytes: ByteArray,
    ) {
        if (name !in records && records.size >= maxEntries) {
            throw LimitExceededException("too many entries")
        }
        records[name] = bytes.copyOf()
    }

    @Synchronized
    override fun delete(name: String) {
        records.remove(name)
    }

    @Synchronized
    override fun names(): Set<String> = records.keys.toSet()

    @Synchronized
    override fun clear() {
        records.clear()
    }

    override fun toString(): String = "InMemoryBackend"
}
