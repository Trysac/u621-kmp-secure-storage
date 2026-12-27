# kmp-secure-storage

Stores small secrets encrypted with AES-GCM behind one interface, with keys that come from a replaceable platform key provider. A plain Kotlin/JVM library with no dependencies beyond the JDK.

Tokens often end up in plain preferences because the Android Keystore and the iOS Keychain have different and difficult interfaces. This library gives one small interface, `SecureStorage`, and moves the platform-specific part behind the `KeyProvider` port.

## Installation

The package is not published. Install from the repository: clone it next to your project and use a Gradle composite build.

```kotlin
// settings.gradle.kts
includeBuild("../u621-kmp-secure-storage")

// build.gradle.kts
dependencies { implementation("io.github.trysac:kmp-secure-storage:0.1.0") }
```

## Usage

```kotlin
import io.github.trysac.kmp_secure_storage.*

fun main() {
    val storage = SecureStorage(InMemoryBackend(), InMemoryKeyProvider())
    storage.put("token", "abc".toByteArray())
    println(String(storage.get("token")!!))
}
```

On the JVM with files and a PKCS12 key store. The first `rotateKey()` creates the first key, because a lost key store is never replaced silently:

```kotlin
import io.github.trysac.kmp_secure_storage.*
import java.nio.file.Path

fun main() {
    val keys = Pkcs12KeyProvider(Path.of("keys.p12"), "changeit".toCharArray())
    val storage = SecureStorage(FileBackend(Path.of("secrets")), keys)
    storage.rotateKey()
    storage.put("token", "abc".toByteArray())
    storage.rotateKey() // new key; old records are written again, old keys stay
}
```

Both examples are run by `ReadmeExampleTest`.

## Public API

- `SecureStorage(backend, keyProvider)`: `put(name, bytes)`, `get(name)` (a missing name gives `null`), `remove(name)`, `names()` (sorted), `clear()`, `rotateKey()` (returns the new key id).
- `StorageBackend`: `read`, `write`, `delete`, `names`, `clear`. Implementations: `FileBackend(directory, maxEntries = 10000)` and `InMemoryBackend(maxEntries = 1024)`.
- `KeyProvider`: `currentKeyId()`, `key(id)`, `rotate()`. Implementations: `Pkcs12KeyProvider(path, password: CharArray, random)` and `InMemoryKeyProvider(random, createInitialKey = true)`, which also offers `lose()` to simulate a lost key store.

## Behaviour

- Each value is one record: `0x01`, key id length, key id, a random 12 byte nonce, ciphertext and the 16 byte tag, with `AES/GCM/NoPadding`. Writing the same value twice gives different bytes. The header and the name are authenticated, so moving a record to another name or changing any byte throws `TamperedException`; an unknown format byte throws `UnsupportedFormatException`.
- `rotateKey()` creates a new key and writes every record again with it, one atomic write each. Old keys are kept, so a stop in the middle leaves every record readable.
- A lost key store gives `KeyUnavailableException`, never an empty value. A record that names a key id the provider does not know, while the provider has other keys, is reported as `TamperedException`.

## Errors

Every error extends `StorageException`, which has a stable `code`:

- `TamperedException` (code `tampered`): a record was changed, moved or is malformed.
- `UnsupportedFormatException` (code `unsupported_format`): a subclass of `TamperedException` for an unknown format byte.
- `KeyUnavailableException` (code `key_unavailable`): no usable key or key store.
- `LimitExceededException` (code `limit_exceeded`): a size or entry count limit was exceeded.
- `StorageException` (code `invalid_name`): a name is outside 1 to 100 UTF-8 bytes.

## Limits

- Names: 1 to 100 UTF-8 bytes.
- Values: at most 65536 bytes; a record is at most 65821 bytes.
- Backends: 1024 entries in memory, 10000 files by default; writes beyond the limit are rejected, not evicted.
- Keys: at most 256 keys per provider; key ids are 1 to 255 ASCII characters.

## The platform port

An Android Keystore or iOS Keychain adapter is NOT included. It would implement this port:

```kotlin
interface KeyProvider {
    fun currentKeyId(): String
    fun key(id: String): SecretKey?
    fun rotate(): String
}
```

`StorageBackend` (`read`, `write`, `delete`, `names`, `clear`) is the second port, for preferences or databases.

## What was tested

The logic ran on the JVM only. Nothing ran on a device, an emulator or iOS. AES-GCM is checked against the NIST test case 1 tag `58e2fccefa7e3061367f1d57a4e7455a`. Tests use no network.

## How to verify

```
java scripts/Gradle.java test
```

## Security

See [docs/SECURITY.md](docs/SECURITY.md) for the threat model. Names are not secret: `FileBackend` uses them as file names.

## License

MIT.
