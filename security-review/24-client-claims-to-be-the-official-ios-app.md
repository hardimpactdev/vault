# The Mac app tells the server it is the official iOS client

- **Severity:** low
- **Category:** reliability
- **Location:** `Shared/VaultAPI.swift:51`

## What is wrong

Every token request uses `client_id` `mobile` and `deviceType` `1`. In Bitwarden's device list, type 1 is iOS. The same values are used on the Mac. The user agent is `Vault/0.2`, while `project.yml` says the Mac app is 0.21.0. The `Bitwarden-Client-Version` header is the fixed string `2026.6.0`.

The Chrome extension manifest is `0.17.0`, which does not match the app either.

## Impact

Vaultwarden's device list and new-device mail show an iPhone named "Vault", including for sessions that exist only on this Mac. A server rule that treats the official mobile client differently applies to this app. The version headers do not identify the build you are actually running, which makes a later incident harder to trace.

## Suggestion

Use a distinct device type for the Mac, and send this app's real version in both headers. Keep `client_id` only if this Vaultwarden requires it, and document that choice. Bump the extension manifest with the app.
