# A page script can raise Touch ID, and cancel does not lock the vault again

- **Severity:** high
- **Category:** security
- **Location:** `ChromeExtension/background.js:469`

## What is wrong

Passkey and password-save messages are sent with `allowUnlock: true`. The content script does not require a trusted click.

`browser-content.js` forwards any same-window `vault-passkey-request`. It also listens for `submit` and does not check `event.isTrusted`. An off-screen form still counts as visible: `getClientRects()` is non-empty for an element positioned outside the viewport. The service worker then opens a native host with `allowUnlock: true`.

The host treats that flag as permission to unlock the shared Mac session (`ChromeNativeHost.unlockIfAllowed`). Touch ID, or the master-password window, runs for a request the user did not start.

`ownsUnlock` is cleared as soon as `vault.unlock()` returns, before the passkey or save sheet is shown:

```swift
ownsUnlock = true
await vault.unlock(password: password)
ownsUnlock = false
```

`finish()` locks only `if ownsUnlock`. Cancel, success, and failure all leave the desktop session unlocked. If the vault was already unlocked, `request.allowUnlock == true` still calls `activity()`, which resets the idle timer.

## Impact

After the optional `https://*/*` grant, script on the page can summon Touch ID. Approving it decrypts the vault, arms the SSH agent (see the SSH finding), and keeps that state for the lock policy. "Only when I lock Vault" means it stays unlocked. Dismissing the sheet does not undo the unlock. Repeating the request also postpones the idle lock.

## Suggestion

Require a real user activation before `allowUnlock`. If this request is what unlocked the vault, lock again when the sheet ends without an explicit "keep Vault unlocked" choice. Do not refresh the idle timer until the user confirms the passkey or the save.
