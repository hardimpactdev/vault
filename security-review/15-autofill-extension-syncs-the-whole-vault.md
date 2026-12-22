# The AutoFill extension refreshes tokens and downloads a full sync

- **Severity:** medium
- **Category:** security
- **Location:** `AutoFill/PasswordSaveView.swift:19`

## What is wrong

The project security notes say the extension never makes network requests and only reads the encrypted cache. Password save does not follow that rule:

```swift
await vault.sync()
```

`VaultSession.sync` reads the refresh token from the shared keychain, rotates it, and downloads `/api/sync`. Passkey registration and OTP save use the same refresh path. The Mac AutoFill extension also has `com.apple.security.network.client`. The iPhone extension has no extra entitlement, and iOS still allows the request.

The extension process is a credential-provider UI hosted inside Safari or another app. It now holds a bearer token and a freshly decrypted vault, not only the one item being saved.

## Impact

A bug in the extension, or a future change that logs `vault.error` from an SDK failure, can expose more than the cached ciphertext. The refresh token is also exercised from a process that is not the main app. Sign-out from the main app is the only revocation, and it is local (see the revoke finding).

## Suggestion

Keep the server write, but do it from the main app, or fetch and decrypt only the one cipher being updated. Change the security notes so they describe the save and passkey paths instead of saying the extension never uses the network.
