# Security

## Threat model

Defended against: reading secrets from a copied data directory or preferences without the key; changing, truncating or swapping records. Every byte of a record and the record name are authenticated with AES-256-GCM, using a fresh random 12 byte nonce per write.

Not defended against:

- an attacker who can read the PKCS12 key file and its password;
- a compromised process that can use the keys;
- rollback of a record to an older valid value for the same name;
- visibility of names, sizes and the number of records (`FileBackend` file names are the hex of the name);
- loss of the key file, which makes the records unreadable.

## Rules

- No own cryptography: JCE `AES/GCM/NoPadding` only.
- Inputs are limited: names 1 to 100 UTF-8 bytes, values 65536 bytes, records 65821 bytes, entry and key counts capped.
- Messages of exceptions and `toString()` never include values, keys or passwords.
- The PKCS12 password is copied into the provider; the caller should wipe its own array. The key file is written with owner-only permissions where the file system supports POSIX attributes; otherwise default permissions apply, so restrict the directory.
- Android Keystore and iOS Keychain adapters are not included and not tested here.
