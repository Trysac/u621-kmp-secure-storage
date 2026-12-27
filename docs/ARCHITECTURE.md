# Architecture

`SecureStorage` is the facade. It talks to two ports and owns the record format.

- `StorageBackend` persists opaque records by name (`FileBackend`, `InMemoryBackend`).
- `KeyProvider` supplies AES keys by id (`Pkcs12KeyProvider`, `InMemoryKeyProvider`). A platform keystore adapter would implement it.
- `RecordCodec` (internal) builds and parses records: `0x01 | idLen | id | nonce(12) | ciphertext | tag(16)`. The header bytes and the name are the GCM associated data.
- `FileBackend` writes each record to a temporary file, syncs it and renames it over the target, so a failed write never damages the previous record.

## Decisions

- Records are replaced atomically, and key rotation never deletes old keys. Together they make a stopped rotation safe.
- Every changed byte must be an error. `UnsupportedFormatException` extends `TamperedException`, so a changed format byte also counts as tampering.
- A record that names an unknown key id throws `KeyUnavailableException` only when the provider holds no key at all, and `TamperedException` otherwise, because a changed id byte cannot be told from a lost old key.
- Stores reject writes beyond their entry limit instead of evicting, because dropping a secret silently is worse than a failed write.
- Errors: one base class `StorageException` with a stable `code`; messages are constants and never contain input.
