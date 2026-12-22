# Sign-out deletes the local refresh token and leaves it valid on the server

- **Severity:** medium
- **Category:** security
- **Location:** `Shared/VaultSession.swift:700`

## What is wrong

`signOut()` locks memory, clears Apple's code suggestions, and deletes the keychain items and the encrypted cache. It never calls the identity server to revoke the refresh token or the access token.

There is no revoke method on `VaultAPI`. Login and refresh only post to `identity/connect/token`.

## Impact

A refresh token copied before sign-out, from a backup, a crash report, or a compromised device that still has the keychain item, keeps working until the server expires it. Sign-out looks complete on this Mac or phone and does not end the server session.

## Suggestion

Before deleting the keychain item, post the refresh token to Vaultwarden's revoke endpoint (`identity/connect/revoke` or the logout route this server actually implements). If the server is unreachable, keep the local session and show the error, the same way a failed suggestion wipe already aborts sign-out.
