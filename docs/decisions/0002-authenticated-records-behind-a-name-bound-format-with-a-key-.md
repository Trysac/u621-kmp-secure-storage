# Authenticated records behind a name-bound format with a key-provider port

Status: accepted (generated, pending human review)

## Context

Tokens are kept in plain preferences because platform keystores differ. We need one small interface, AES-GCM records that detect any change, safe key rotation, and a platform port that can be swapped.

## Decision

Each value is a record 0x01 | id length | key id | 12-byte random nonce | ciphertext+tag with AES/GCM/NoPadding. The header and the name are the associated data. KeyProvider and StorageBackend are ports; Pkcs12KeyProvider, InMemoryKeyProvider, FileBackend and InMemoryBackend are the JVM adapters. rotateKey creates a new key, keeps old keys and replaces records one atomic write at a time. UnsupportedFormatException extends TamperedException so every changed byte is a tamper error. An unknown key id is a KeyUnavailableException only when the provider has no key at all. Stores reject writes beyond their entry limit instead of evicting.

## Consequences

A stopped rotation is safe and can simply be run again. Moved or changed records are always detected. A lost old key after rotation is reported as tampering when other keys exist. Names are visible in file names. No Android or iOS adapter ships, and nothing was run on a device.
