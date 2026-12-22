# Lock-screen activation, joined unlocks and SSH hand-over — 2026-11-11

Build 135. On build 134, with Vault locked and its window open behind Chrome, Chrome's passkey panel showed "Enter your master password" instead of Touch ID.

## What changed

- **Lock screen only in the active app.** `MacVaultCoordinator.activate()` runs
  only when Vault is the active app (`NSApp.isActive`) or on real desktop intent
  (Dock reopen, "Open Vault"). A closing popup, a scene phase or a vault that
  stops being busy no longer starts the lock screen's Touch ID behind another
  app. That prompt could never be answered: macOS pauses it while the app is not
  active. It held the session "unlocking" (busy) for 55 s at a time and renewed.
- **Joined unlocks keep Touch ID.** A browser request that waits for another
  unlock still waits, and needs no prompt when that unlock succeeds. When that
  unlock ends without unlocking, the request now offers Touch ID (when the sensor
  can evaluate and biometrics are on), not the master password. This replaces
  the rule in notes 43 and 46 that "a failed shared unlock shows password
  fallback without another biometric attempt". The new attempt is a fresh
  request-owned unlock with its own `LAContext`, deadline and validity gate.
- **Ending an uncommitted unlock is not a lock.** `VaultSession.cancelUnlock`,
  and an unlock whose request became invalid, call `lock()` only when that
  request's unlock has committed (`isUnlocked`). An attempt that has not committed
  is abandoned: owner cleared, generation bumped (its SDK steps stop at their
  next check), and an access token fetched by the recovery path dropped. Before,
  the full `lock()` also invalidated every request observing the lock and fired
  the SSH agent's lock handling, so the lock screen giving up its attempt ended
  the SSH or browser request that had just taken the sensor over. A committed
  unlock is still revoked by `lock()` exactly as before.
- **SSH and browser requests take the sensor from a listening lock screen.** With
  Vault active and its lock screen listening for Touch ID, the SSH agent refused
  every request ("Vault is busy"), non-panel browser and Conn unlock requests
  waited up to 55 s on `vault.busy`, and Safari's session bridge failed to unlock.
  `MacSSHAgent`, `ChromeFillController` and `SafariSessionBridge` now retire a
  listening lock screen (`DesktopUnlock.listeningForTouchID`, then `cancel()`)
  so the incoming request takes the sensor over right away. Other busy work
  (sync, save, another unlock) still waits or refuses as before.

## Unchanged

Per-app SSH approval, the signing confirmation, request validity gates, the
115 s browser and 55 s authentication deadlines, the document round trip before
a passkey signs, and the unlocked-passkey rule of note 62. No new prompt path,
no system-panel fallback and no password default were added.

