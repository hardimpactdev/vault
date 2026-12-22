# Keychain updates delete the old item before the new one is stored

- **Severity:** low
- **Category:** reliability
- **Location:** `Shared/VaultStorage.swift:103`

## What is wrong

`VaultKeychain.save` deletes the existing item, then calls `SecItemAdd`. There is no transaction. A crash, jetsam, or a failure from `SecItemAdd` after a successful delete removes the refresh token or the biometric unlock key.

Refresh rotation in `VaultSession` depends on this write. The server may already have invalidated the previous refresh token.

## Impact

A crash in that window signs the user out locally, or disables biometrics, even though they did not ask to sign out. They need the master password. If the server rotated the refresh token and the new value was never stored, they need to sign in online again.

## Suggestion

Add the new item under a temporary account name, then delete the old one, or use `SecItemUpdate` when the item already exists. Treat a failed add after a delete as a hard error the UI must show.
