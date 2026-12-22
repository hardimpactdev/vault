# A locked inline picker starts a native process every two seconds

- **Severity:** low
- **Category:** performance
- **Location:** `ChromeExtension/background.js:319`

## What is wrong

When the inline picker is locked, `checkSharedUnlock` runs every 2000 ms. Each pass calls `native()`, which `connectNative`s `com.nckrtl.vault`, waits for a `status` reply, and disconnects.

`allowUnlock` is false on this path, so the poll does not prompt. It does launch a short-lived signed copy of Vault.

## Impact

One open locked picker starts about 30 processes a minute until the user focuses away or the 120 second inline session ends. That shows up in Activity Monitor and costs CPU on every login page left sitting on a locked vault.

## Suggestion

Ask the already-running Mac app over the existing socket, or back off (for example 2s, 5s, 15s) while the picker stays locked.
