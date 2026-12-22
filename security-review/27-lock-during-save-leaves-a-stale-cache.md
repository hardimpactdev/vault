# A lock during a save can report success and leave the cache stale

- **Severity:** medium
- **Category:** reliability
- **Location:** `Shared/VaultSession.swift:354`, `Vault/ContentView.swift:137`

## What is wrong

iOS locks on any inactive scene while the vault is unlocked, including a notification banner or Control Center. That call does not check `busy` and does not cancel the in-flight `URLSession` work. `lock()` only replaces `generation` and drops the decrypted state.

`saveLogin`, `saveCode`, and `saveSSHKey` treat a generation mismatch after a confirmed POST as success. They return `true` and skip the cache write:

```swift
saved = true
guard operation == generation else { return true }
```

The editor treats that `true` as a finished save (`LoginEditor.swift:144`). Unlock reads the encrypted cache only. It does not sync (`VaultSession.unlock`, lines 142–169). The next unlock therefore shows the pre-save cipher until a later sync.

`savePassword` is the other branch of the same hole. It sets `passwordSaveNeedsReview` before the POST, then returns `false` on a generation mismatch without setting `error`. `lock()` does not clear that flag, so the next save stays blocked until "Check saved password".

Both settings forms are `.disabled(vault.busy)`, so Sign out cannot start during the request. `signOut()` would also return immediately if it did (`guard !busy`). The live trigger is `lock()`.

A lock during `api.refresh` does not, on current Vaultwarden, strand the keychain token. `auth::refresh_tokens` re-encodes a JWT around the existing `device.refresh_token` and `refresh_login` does not replace that column. The previous refresh JWT still resolves. This is not finding 23, which is a crash between keychain delete and add.

## Impact

Background the iPhone during a save and the server can commit the new item while this device keeps the old one. Offline use after the next unlock shows the old password, notes, or SSH key. A second create, after a create that returned `true` without a cache update, can insert a duplicate. The revision check stops an edit from overwriting the server copy, because the editor's revision is the stale local one and the server's is newer.

Mac hits the same return when sleep, session resign, or the screen lock runs `MacVaultCoordinator.lock()` during the POST.

## Suggestion

Cancel the request on lock, or finish the cache write with the generation that started the save when the POST has already succeeded. Do not return `true` until `VaultStorage.save` has completed. Surface `passwordSaveNeedsReview` with the same "sync and check" error the catch path already uses.
