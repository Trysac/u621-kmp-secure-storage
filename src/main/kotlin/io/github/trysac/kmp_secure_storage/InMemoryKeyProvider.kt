package io.github.trysac.kmp_secure_storage

import java.security.SecureRandom
import javax.crypto.SecretKey

private const val MAX_MEMORY_KEYS = 256

/** Key provider that keeps keys in memory; meant for tests. Holds at most 256 keys. */
public class InMemoryKeyProvider(
    private val random: SecureRandom = SecureRandom(),
    createInitialKey: Boolean = true,
) : KeyProvider {
    private val keys = LinkedHashMap<String, SecretKey>()
    private var sequence = 0

    init {
        if (createInitialKey) {
            rotate()
        }
    }

    @Synchronized
    override fun currentKeyId(): String = keys.keys.lastOrNull() ?: throw KeyUnavailableException()

    @Synchronized
    override fun key(id: String): SecretKey? = keys[id]

    @Synchronized
    override fun rotate(): String {
        if (keys.size >= MAX_MEMORY_KEYS) {
            throw LimitExceededException("too many keys")
        }
        sequence += 1
        val id = KeyMaterial.idFor(sequence)
        keys[id] = KeyMaterial.generate(random)
        return id
    }

    /** Forgets every key, which simulates a lost key store. */
    @Synchronized
    public fun lose() {
        keys.clear()
    }

    override fun toString(): String = "InMemoryKeyProvider"
}
