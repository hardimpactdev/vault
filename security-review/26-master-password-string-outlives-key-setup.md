# The master password string stays live through decrypt and cache writes

- **Severity:** nit
- **Category:** security
- **Location:** `Shared/VaultSession.swift:111`

## What is wrong

`login` and `unlock(password:)` pass the master password into `initialize`, which hands it to the SDK. The same `password` parameter is still in scope while the client decrypts the vault, writes the keychain, and writes the encrypted cache. It is not stored on the session and it is not logged.

Swift will not zero the buffer. Dropping the only strong reference earlier still shortens the window in which a dump can see it. The project already documents that Swift copies are not wiped. This is the call site where the password itself, not a decrypted item, is kept longer than the SDK needs it.

## Suggestion

Copy the password into a local `var`, pass that into `initialize`, then set it to `""` before `decrypt`.
