# Authenticator 2FA from Vaultwarden is treated as a bad password

- **Severity:** high
- **Category:** reliability
- **Location:** `Shared/VaultAPI.swift:173`

## What is wrong

A 400 login response is treated as two-factor only when `TwoFactorProviders` is a JSON array of numbers:

```swift
if let body = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
   let providers = body["TwoFactorProviders"] as? [Int], !providers.isEmpty {
    throw TwoFactorRequired(providers: providers)
}
```

Current Vaultwarden does not send that shape. `json_err_twofactor` in `src/api/identity.rs` sets `TwoFactorProviders` with `providers.iter().map(ToString::to_string)`, so the array is `["0"]`, not `[0]`. The object `TwoFactorProviders2` is the one keyed by provider id, and this client never reads it.

`as? [Int]` fails. The client then shows "Sign-in was rejected. Check your email, password, and verification code." `twoFactorProviders` stays empty, so the Mac sign-in form (`Mac/MacContentView.swift`) and the iPhone form (`Vault/ContentView.swift`, which checks `contains(0)`) never reveal the code field.

## Impact

An account with authenticator 2FA cannot sign in to this client against current Vaultwarden. The password was accepted. The user is told it was not. Turning 2FA off is the only way through. This is the server the project documents (`https://vault.example.test`).

I confirmed the Vaultwarden source shape. I did not send a live login to that server.

## Suggestion

Accept provider ids that are either numbers or numeric strings. Also read the keys of `TwoFactorProviders2`. If a 400 `invalid_grant` body contains either field, show the authenticator step instead of the bad-password message. Add a fixture whose JSON uses strings, which is what Vaultwarden returns.
