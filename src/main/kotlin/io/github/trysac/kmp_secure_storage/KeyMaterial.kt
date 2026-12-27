package io.github.trysac.kmp_secure_storage

import java.security.SecureRandom
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/** Key generation and key id helpers shared by the key providers. */
internal object KeyMaterial {
    private const val KEY_BITS = 256

    fun generate(random: SecureRandom): SecretKey {
        val generator = KeyGenerator.getInstance("AES")
        generator.init(KEY_BITS, random)
        return generator.generateKey()
    }

    /** Fixed-width lower-case hex id, so that ids sort in creation order. */
    fun idFor(sequence: Int): String = "%08x".format(sequence)
}
