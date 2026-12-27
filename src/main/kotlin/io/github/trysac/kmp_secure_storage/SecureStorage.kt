package io.github.trysac.kmp_secure_storage

import java.security.SecureRandom
import javax.crypto.SecretKey

/**
 * Stores small secrets (at most 65536 bytes each) as AES-256-GCM records in a [StorageBackend]
 * with keys from a [KeyProvider]. The name is authenticated, so a record cannot be moved to
 * another name. Names are 1 to 100 UTF-8 bytes. Instances are thread safe.
 */
public class SecureStorage(
    private val backend: StorageBackend,
    private val keyProvider: KeyProvider,
    private val random: SecureRandom = SecureRandom(),
) {
    /** Encrypts [bytes] with the current key and stores them under [name]. */
    @Synchronized
    public fun put(
        name: String,
        bytes: ByteArray,
    ) {
        NameRules.check(name)
        if (bytes.size > RecordCodec.MAX_VALUE_BYTES) {
            throw LimitExceededException("value is larger than 65536 bytes")
        }
        val id = keyProvider.currentKeyId()
        backend.write(name, encrypt(name, bytes, id, keyProvider.key(id) ?: throw KeyUnavailableException()))
    }

    /**
     * Returns the value stored under [name], or null when there is none.
     *
     * @throws TamperedException when the record was changed or moved
     * @throws KeyUnavailableException when the key provider has no key
     */
    @Synchronized
    public fun get(name: String): ByteArray? {
        NameRules.check(name)
        val record = backend.read(name) ?: return null
        return decrypt(name, record)
    }

    /** Removes the value stored under [name]. */
    @Synchronized
    public fun remove(name: String) {
        NameRules.check(name)
        backend.delete(name)
    }

    /** Returns every stored name, sorted. */
    @Synchronized
    public fun names(): Set<String> = backend.names().toSortedSet()

    /** Removes every value. */
    @Synchronized
    public fun clear() {
        backend.clear()
    }

    /**
     * Creates a new key and writes every record again with it; returns the new key id.
     * Old keys are kept and each record is replaced atomically, so a stop at any point leaves
     * every record readable; calling this again finishes the job.
     */
    @Synchronized
    public fun rotateKey(): String {
        val newId = keyProvider.rotate()
        val newKey = keyProvider.key(newId) ?: throw KeyUnavailableException()
        for (name in backend.names().sorted()) {
            reencrypt(name, newId, newKey)
        }
        return newId
    }

    override fun toString(): String = "SecureStorage"

    private fun encrypt(
        name: String,
        plain: ByteArray,
        id: String,
        key: SecretKey,
    ): ByteArray {
        val nonce = ByteArray(RecordCodec.NONCE_BYTES)
        random.nextBytes(nonce)
        return RecordCodec.seal(name, plain, id, key, nonce)
    }

    private fun decrypt(
        name: String,
        record: ByteArray,
    ): ByteArray {
        val header = RecordCodec.parseHeader(record)
        val key =
            keyProvider.key(header.keyId) ?: run {
                // Throws KeyUnavailableException when the provider holds no key at all.
                keyProvider.currentKeyId()
                throw TamperedException("record names a key that is not known")
            }
        return RecordCodec.unseal(name, record, header, key)
    }

    private fun reencrypt(
        name: String,
        newId: String,
        newKey: SecretKey,
    ) {
        val record = backend.read(name) ?: return
        if (RecordCodec.parseHeader(record).keyId == newId) {
            return
        }
        val plain = decrypt(name, record)
        try {
            backend.write(name, encrypt(name, plain, newId, newKey))
        } finally {
            plain.fill(0)
        }
    }
}
