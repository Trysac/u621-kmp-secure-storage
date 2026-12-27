package io.github.trysac.kmp_secure_storage

import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

private const val STORE_TYPE = "PKCS12"
private const val KEY_ALGORITHM = "AES"
private const val MAX_STORE_KEYS = 256
private const val ID_RADIX = 16

/**
 * JVM key provider that keeps AES keys in a password protected PKCS12 file at [path].
 *
 * A missing file is an empty provider: use `SecureStorage.rotateKey()` once to create the first key.
 * A lost file is never replaced silently, so a lost key gives [KeyUnavailableException].
 */
public class Pkcs12KeyProvider(
    private val path: Path,
    password: CharArray,
    private val random: SecureRandom = SecureRandom(),
) : KeyProvider {
    private val secret: CharArray = password.copyOf()
    private val store: KeyStore = openStore()

    @Synchronized
    override fun currentKeyId(): String = ids().lastOrNull() ?: throw KeyUnavailableException()

    @Synchronized
    override fun key(id: String): SecretKey? {
        if (id !in ids()) {
            return null
        }
        try {
            val material = store.getKey(id, secret)
            return material?.let { SecretKeySpec(it.encoded, KEY_ALGORITHM) }
        } catch (e: GeneralSecurityException) {
            throw KeyUnavailableException("key cannot be read from the key store", e)
        }
    }

    @Synchronized
    override fun rotate(): String {
        val id = nextId()
        append(id)
        return id
    }

    override fun toString(): String = "Pkcs12KeyProvider"

    private fun ids(): List<String> = store.aliases().toList().sorted()

    private fun nextId(): String {
        val existing = ids()
        if (existing.size >= MAX_STORE_KEYS) {
            throw LimitExceededException("too many keys")
        }
        val last = existing.lastOrNull()?.toIntOrNull(ID_RADIX) ?: 0
        return KeyMaterial.idFor(last + 1)
    }

    private fun append(id: String) {
        try {
            val entry = KeyStore.SecretKeyEntry(KeyMaterial.generate(random))
            store.setEntry(id, entry, KeyStore.PasswordProtection(secret))
            persist()
        } catch (e: IOException) {
            store.deleteEntry(id)
            throw KeyUnavailableException("key store cannot be saved", e)
        } catch (e: GeneralSecurityException) {
            store.deleteEntry(id)
            throw KeyUnavailableException("key store cannot be saved", e)
        }
    }

    private fun persist() {
        val absolute = path.toAbsolutePath()
        Files.createDirectories(absolute.parent)
        val temp = absolute.resolveSibling(absolute.fileName.toString() + ".tmp")
        try {
            Files.deleteIfExists(temp)
            if ("posix" in temp.fileSystem.supportedFileAttributeViews()) {
                Files.createFile(
                    temp,
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")),
                )
            } else {
                Files.createFile(temp)
            }
            Files.newOutputStream(temp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING).use {
                store.store(it, secret)
                it.flush()
            }
            FileChannel.open(temp, StandardOpenOption.WRITE).use { it.force(true) }
            Files.move(temp, absolute, StandardCopyOption.ATOMIC_MOVE)
        } finally {
            Files.deleteIfExists(temp)
        }
    }

    private fun openStore(): KeyStore {
        val keyStore = KeyStore.getInstance(STORE_TYPE)
        try {
            if (Files.isRegularFile(path)) {
                Files.newInputStream(path).use { keyStore.load(it, secret) }
            } else {
                keyStore.load(null, secret)
            }
        } catch (e: IOException) {
            throw KeyUnavailableException("key store cannot be opened", e)
        } catch (e: GeneralSecurityException) {
            throw KeyUnavailableException("key store cannot be opened", e)
        }
        return keyStore
    }
}
