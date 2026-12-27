# Project record

## Objective

Stores small secrets encrypted with AES-GCM behind one interface, with keys that come from a replaceable platform key provider. Tokens often end up in plain preferences because the Android Keystore and the iOS Keychain have different and difficult interfaces; this library gives one small API and keeps the platform part behind a port.

## Scope

- In scope: `SecureStorage`, the `StorageBackend` and `KeyProvider` ports, `FileBackend`, `InMemoryBackend`, `Pkcs12KeyProvider`, `InMemoryKeyProvider`, and the exception types `TamperedException`, `UnsupportedFormatException`, `KeyUnavailableException`, `LimitExceededException` and `StorageException`.
- Out of scope: biometric prompts, large files, synchronisation between devices, own cryptographic algorithms, and Android Keystore or iOS Keychain adapters.

## Timeline

| Date | Event                                                 |
| ---- | ----------------------------------------------------- |
| 2026 | Repository created from the factory utility template. |

## Effort metrics

Measured values only; a value that has not been measured stays "pending measurement".

| Metric                  | Value               |
| ----------------------- | ------------------- |
| Tokens (input / output) | 257238 / 79117      |
| Hours (human)           | pending measurement |
| Cost (USD)              | 0.5526              |
