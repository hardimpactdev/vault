# Chrome passkeys report user verification for the whole unlock

**Resolved for public release.** Vault now separates native presence from fresh verification for assertions and creation. See [62](62-mac-host-and-passkey-flow.md). The original report follows.

- **Severity:** medium
- **Category:** security
- **Location:** `Shared/Passkeys.swift:144`, `Mac/BrowserPasskeys.swift:92`

## What is wrong

The Chrome assertion path builds `PasskeyCallbacks` and asks the SDK to authenticate with the page's JSON. `checkUser` then reports the user as present and verified whenever the Mac session is still unlocked:

```swift
func checkUser(options: CheckUserOptions, hint: UiHint) async throws -> CheckUserResult {
    guard await stillAuthorized() else { throw VaultError.message("Vault locked.") }
    // The extension requires a fresh Face ID/master-password unlock and an
    // explicit tap on this credential before constructing these callbacks.
    return CheckUserResult(userPresent: true, userVerified: true)
}
```

That comment describes Apple's AutoFill extension, which unlocks a fresh `VaultSession` for the request. The Chrome path uses the same callback on the long-lived Mac session. `usePasskey` (`ChromeNativeHost.swift:292`) does not start a new Touch ID or password prompt. The confirmation is a button in `ChromeFillView` (line 440).

`stillAuthorized` is `isUnlocked && generation == operation`. The default Mac lock policy is 15 minutes, and `explicitOnly` never expires from inactivity (`MacVaultCoordinator.swift:13`). Fills call `activity()`, which resets the timer. `RegistrationCallbacks.checkUser` ( `PasskeyRegistration.swift:148` ) returns the same pair for passkey creation.

PRF and `largeBlob` are still rejected, counters other than `"0"` are refused, and `saveCredential` on the assertion store throws. Those checks are unchanged.

## Impact

A relying party that trusts `uv` treats a passkey click during an already-open vault as a fresh biometric or PIN. With "Only when I lock Vault", that unlock can be hours old. The page still has to get a click in the Vault window, so this is not a silent assertion. It is a false verification bit. Finding 11 is who can unlock the session. This is what the assertion tells the site after that.

## Suggestion

Return `userVerified: true` only after a biometric or master-password check performed for this ceremony. A button click is `userPresent`. Keep Apple's fresh-unlock path, and do not reuse its comment for the Mac session.
