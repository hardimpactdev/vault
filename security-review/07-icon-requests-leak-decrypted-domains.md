# Icon fetches send decrypted website hosts to the vault server

- **Severity:** medium
- **Category:** security
- **Location:** `Mac/ChromeNativeHost.swift:363`

## What is wrong

Suggestion rows load icons from the vault server after unlock:

```swift
let data = try await api.websiteIcon(host: host)
```

`VaultAPI.websiteIcon` requests `{server}/icons/{host}/icon.png` with no bearer token. `WebsiteIconDomain.host(for:)` takes that host from a decrypted login URI. The same endpoint is used for icons in the app UI.

The picker comment says local artwork makes no remote favicon request. That is true for the extension page. The native host still makes the request, using the decrypted host as a URL path.

## Impact

Vaultwarden cannot read URI fields inside a cipher. This request tells the server, and anyone who can read its logs or reverse proxy, which domains are in the vault and which ones the user is filling. The path is inside TLS, so a passive network observer sees only the vault host. The server operator sees the domain.

## Suggestion

Keep the generic key icon for Chrome rows, which the picker already draws. If the app keeps server icons, download them only when the user opens an item, and document that the vault server learns that host.
