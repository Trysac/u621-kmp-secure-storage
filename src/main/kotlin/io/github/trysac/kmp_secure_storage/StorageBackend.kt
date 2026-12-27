package io.github.trysac.kmp_secure_storage

/** Port that persists opaque, already encrypted records by name. */
public interface StorageBackend {
    /** Returns the record stored under [name], or null when there is none. */
    public fun read(name: String): ByteArray?

    /** Stores [bytes] under [name], replacing any previous record; a failed write must not damage it. */
    public fun write(
        name: String,
        bytes: ByteArray,
    )

    /** Removes the record under [name]; removing a missing name is not an error. */
    public fun delete(name: String)

    /** Returns every stored name. */
    public fun names(): Set<String>

    /** Removes every record. */
    public fun clear()
}
