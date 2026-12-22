# Website login preferences keep hostnames after lock

- **Severity:** low
- **Category:** security
- **Location:** `Shared/WebsiteLoginPreference.swift:15`

## What is wrong

AutoFill stores the hostname and the item UUID of recent fills in the app-group defaults, up to 100 entries:

```swift
private static var defaults: UserDefaults { UserDefaults(suiteName: VaultStorage.group) ?? .standard }

static func remember(_ id: String, services: [String]) {
    ...
    defaults.set(Array(entries.prefix(100)), forKey: key)
}
```

`signOut()` calls `clear()`. `lock()` does not. The record is not a password, a path, or a username. If the app-group suite is missing, the same entries fall back to `UserDefaults.standard`.

The plist lives in the `group.com.nckrtl.locker` container, next to the encrypted cache. Any same-user process that can read that container can read the host list. The item id is an opaque UUID.

## Impact

Locking the vault leaves a plaintext list of sites the user filled, on disk, until sign-out. That is a browsing history of vault use, not a credential. Finding 07 is the same kind of domain leaving the device toward the icon server. This copy stays local.

## Suggestion

Clear the preference on lock, or keep it only in memory for the unlock. Do not fall back to `UserDefaults.standard` when the suite is missing.
