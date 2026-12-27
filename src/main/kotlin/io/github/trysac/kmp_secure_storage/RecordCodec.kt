package io.github.trysac.kmp_secure_storage

import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Fixed part of a parsed record. */
internal class RecordHeader(
    val keyId: String,
    val bodyOffset: Int,
)

/** Record format: 0x01, id length, id, 12-byte nonce, ciphertext, 16-byte tag. Header and name are AAD. */
internal object RecordCodec {
    const val FORMAT: Byte = 1
    const val NONCE_BYTES = 12
    const val TAG_BYTES = 16
    const val MAX_VALUE_BYTES = 65_536
    private const val MAX_ID_BYTES = 255
    private const val PREFIX_BYTES = 2
    private const val TAG_BITS = 128
    private const val BYTE_MASK = 0xFF
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    const val MAX_RECORD_BYTES = MAX_VALUE_BYTES + PREFIX_BYTES + MAX_ID_BYTES + NONCE_BYTES + TAG_BYTES

    fun seal(
        name: String,
        plain: ByteArray,
        keyId: String,
        key: SecretKey,
        nonce: ByteArray,
    ): ByteArray {
        val idBytes = keyId.toByteArray(Charsets.ISO_8859_1)
        require(idBytes.size in 1..MAX_ID_BYTES) { "key id must be 1 to 255 bytes" }
        val header = byteArrayOf(FORMAT, idBytes.size.toByte()) + idBytes
        val aad = header + name.toByteArray(Charsets.UTF_8)
        return header + nonce + encryptGcm(key, nonce, aad, plain)
    }

    fun parseHeader(record: ByteArray): RecordHeader {
        if (record.size < PREFIX_BYTES || record.size > MAX_RECORD_BYTES) {
            tampered("record has an invalid size")
        }
        if (record[0] != FORMAT) {
            throw UnsupportedFormatException()
        }
        val idLength = record[1].toInt() and BYTE_MASK
        val offset = PREFIX_BYTES + idLength
        if (idLength == 0 || record.size < offset + NONCE_BYTES + TAG_BYTES) {
            tampered("record is malformed")
        }
        return RecordHeader(String(record, PREFIX_BYTES, idLength, Charsets.ISO_8859_1), offset)
    }

    fun unseal(
        name: String,
        record: ByteArray,
        header: RecordHeader,
        key: SecretKey,
    ): ByteArray {
        val nonceEnd = header.bodyOffset + NONCE_BYTES
        val nonce = record.copyOfRange(header.bodyOffset, nonceEnd)
        val aad = record.copyOfRange(0, header.bodyOffset) + name.toByteArray(Charsets.UTF_8)
        return decryptGcm(key, nonce, aad, record.copyOfRange(nonceEnd, record.size))
    }

    fun encryptGcm(
        key: SecretKey,
        nonce: ByteArray,
        aad: ByteArray,
        plain: ByteArray,
    ): ByteArray {
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(TAG_BITS, nonce))
            if (aad.isNotEmpty()) {
                cipher.updateAAD(aad)
            }
            return cipher.doFinal(plain)
        } catch (e: GeneralSecurityException) {
            throw KeyUnavailableException("key cannot encrypt", e)
        }
    }

    fun decryptGcm(
        key: SecretKey,
        nonce: ByteArray,
        aad: ByteArray,
        input: ByteArray,
    ): ByteArray {
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, nonce))
            if (aad.isNotEmpty()) {
                cipher.updateAAD(aad)
            }
            return cipher.doFinal(input)
        } catch (e: GeneralSecurityException) {
            throw TamperedException(cause = e)
        }
    }

    private fun tampered(message: String): Nothing = throw TamperedException(message)
}
