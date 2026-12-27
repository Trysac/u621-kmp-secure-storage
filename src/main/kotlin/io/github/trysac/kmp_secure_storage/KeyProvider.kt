package io.github.trysac.kmp_secure_storage

import javax.crypto.SecretKey

/**
 * Platform port that supplies AES keys by id. An Android Keystore or iOS Keychain adapter
 * would implement it; none is included in this library.
 */
public interface KeyProvider {
    /** Returns the id of the key used for new records; throws [KeyUnavailableException] when there is none. */
    public fun currentKeyId(): String

    /** Returns the key with [id], or null when this provider does not know it. */
    public fun key(id: String): SecretKey?

    /** Creates a new key, makes it current and returns its id (1 to 255 ASCII characters). Old keys stay. */
    public fun rotate(): String
}
