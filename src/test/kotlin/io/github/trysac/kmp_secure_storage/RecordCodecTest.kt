package io.github.trysac.kmp_secure_storage

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import javax.crypto.spec.SecretKeySpec

/** Tests of the record format and of AES-GCM against a published vector. */
class RecordCodecTest {
    private val zeroKey = SecretKeySpec(ByteArray(16), "AES")

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    @Test
    fun `AES-GCM matches the NIST test case 1 tag`() {
        val sealed = RecordCodec.encryptGcm(zeroKey, ByteArray(12), ByteArray(0), ByteArray(0))
        assertEquals("58e2fccefa7e3061367f1d57a4e7455a", hex(sealed))
        val plain = RecordCodec.decryptGcm(zeroKey, ByteArray(12), ByteArray(0), sealed)
        assertEquals(0, plain.size)
    }

    @Test
    fun `seal and unseal round trip`() {
        val plain = "hello".toByteArray()
        val record = RecordCodec.seal("n", plain, "k1", zeroKey, ByteArray(12))
        val header = RecordCodec.parseHeader(record)
        assertEquals("k1", header.keyId)
        assertEquals(4, header.bodyOffset)
        assertArrayEquals(plain, RecordCodec.unseal("n", record, header, zeroKey))
        assertThrows<TamperedException> { RecordCodec.unseal("m", record, header, zeroKey) }
    }

    @Test
    fun `records start with 0x01 and use the AES GCM NoPadding transformation`() {
        val record = RecordCodec.seal("n", "hi".toByteArray(), "k1", zeroKey, ByteArray(12))
        assertEquals(0x01.toByte(), record[0])
        val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            javax.crypto.Cipher.DECRYPT_MODE,
            zeroKey,
            javax.crypto.spec.GCMParameterSpec(128, ByteArray(12)),
        )
        cipher.updateAAD(record.copyOfRange(0, 4) + "n".toByteArray())
        assertArrayEquals("hi".toByteArray(), cipher.doFinal(record.copyOfRange(16, record.size)))
    }

    @Test
    fun `a wrong key is detected`() {
        val record = RecordCodec.seal("n", ByteArray(3), "k1", zeroKey, ByteArray(12))
        val other = SecretKeySpec(ByteArray(16) { 1 }, "AES")
        val header = RecordCodec.parseHeader(record)
        assertThrows<TamperedException> { RecordCodec.unseal("n", record, header, other) }
    }

    @Test
    fun `a key of the wrong type cannot be used`() {
        val wrong = SecretKeySpec(ByteArray(16), "HmacSHA256")
        assertThrows<KeyUnavailableException> {
            RecordCodec.encryptGcm(wrong, ByteArray(12), ByteArray(0), ByteArray(1))
        }
        assertThrows<TamperedException> {
            RecordCodec.decryptGcm(wrong, ByteArray(12), ByteArray(0), ByteArray(20))
        }
    }

    @Test
    fun `seal rejects bad key ids`() {
        assertThrows<IllegalArgumentException> {
            RecordCodec.seal("n", ByteArray(1), "", zeroKey, ByteArray(12))
        }
        assertThrows<IllegalArgumentException> {
            RecordCodec.seal("n", ByteArray(1), "k".repeat(256), zeroKey, ByteArray(12))
        }
    }
}
