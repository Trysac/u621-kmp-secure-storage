# Testing

## Running

```sh
java scripts/Gradle.java test   # JUnit 5 and jqwik tests
java scripts/Check.java         # every gate, as CI and the factory run it
```

## Tests that exist

Tests live in `src/test/kotlin/io/github/trysac/kmp_secure_storage/`:

- `SecureStorageTest.kt`: put, get, remove, names and clear; missing names give `null`; same value written twice gives different bytes; record layout; moving a record to another name throws `TamperedException`; every single byte position of a record is checked; unknown format throws `UnsupportedFormatException`; malformed records; a stopped key rotation keeps every record readable; corrupt records during rotation; a provider without keys; a lost key gives `KeyUnavailableException`; name and size limits; no value or key appears in `toString()` or messages.
- `RecordCodecTest.kt`: AES-GCM against the NIST test case 1 tag, seal and unseal round trip, the `0x01` format byte, wrong keys, wrong key types, invalid key ids.
- `BackendTest.kt`: in-memory and file backends, entry limits, foreign files ignored, temporary files removed, failed rename leaves no temporary file, persistence between instances.
- `KeyProviderTest.kt`: in-memory key creation, rotation and loss, key cap; PKCS12 keys surviving restarts, wrong password and corrupt files, rollback when a key cannot be saved, PKCS12 with file backend across restarts.
- `ReadmeExampleTest.kt`: runs the two README examples as written.
- `TextTest.kt`: hex helper and name rules.
- `TextPropertiesTest.kt`: jqwik properties for hex round trips, storage round trips, repeated writes differing, and detection of any changed byte.

## Policy

- Line coverage of the library (measured by Kover) must stay at or above 80 %; the gate fails below it.
- Tests exercise the public API and assert returned values, thrown exceptions (`assertThrows<T>`) and their messages.
- Property tests (jqwik `@Property`) state invariants such as round trips.
- Tests are deterministic: no network and no wall clock.

## Layout

Tests live in `src/test/kotlin/` in the library's package, one `*Test.kt` class per area.
