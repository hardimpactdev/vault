# A copied secret stays on the Mac pasteboard if Vault quits first

- **Severity:** low
- **Category:** security
- **Location:** `Mac/MacClipboard.swift:17`

## What is wrong

iPhone copies set `localOnly` and an `expirationDate` of 60 seconds. The system clears them even if the app is gone.

Mac copies set `currentHostOnly` and the concealed-type marker, then clear from a `Task` after 60 seconds, or from `clearOwned()` on lock if `changeCount` still matches. Both of those run inside the process. Quit, crash, or `SIGKILL` leaves the secret on the general pasteboard.

## Impact

A password, code, or note copied from the Mac app remains pasteable until something else copies over it. Universal Clipboard is opted out, which is right. Local paste still works.

## Suggestion

Use a pasteboard lifetime the system enforces, or clear the owned change from `applicationWillTerminate` as well as from lock. Tell the user that a copied value is only wiped while Vault is running.
