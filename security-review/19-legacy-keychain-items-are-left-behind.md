# macOS keychain migration copies secrets and leaves the originals

- **Severity:** low
- **Category:** security
- **Location:** `Shared/VaultStorage.swift:125`

## What is wrong

On a miss in the shared keychain group, macOS reads `VaultLegacyKeychainGroup` and writes a second copy:

```swift
if status == errSecSuccess, let data = result as? Data, let value = String(data: data, encoding: .utf8) {
    try save(value, account: account, biometric: biometric)
}
```

Nothing deletes the legacy item. `signOut()` deletes both groups. A normal upgrade does not. The biometric flag is preserved on the new item, which is correct.

## Impact

The refresh token (`WhenUnlockedThisDeviceOnly`) and the biometric user key (`WhenPasscodeSetThisDeviceOnly` plus `biometryCurrentSet`) remain in `com.nckrtl.locker.mac` and in the shared group. Two copies mean two places that must be wiped, and a later bug in one delete path leaves a live credential.

## Suggestion

After a successful copy, delete the legacy query. If that delete fails, do not treat migration as finished.
