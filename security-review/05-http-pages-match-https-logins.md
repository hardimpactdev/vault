# Safari and macOS AutoFill will release a login to an HTTP page on the same host

- **Severity:** medium
- **Category:** security
- **Location:** `Shared/VaultModels.swift:257`

## What is wrong

`DomainMatcher` treats `http` and `https` as the same site. Both the saved URI and the requesting service may use either scheme. Host equality, or a shared base domain, is enough.

Chrome fill does not have this hole. `ChromeFillRequest.isValid` requires `https`. The native AutoFill extensions do not. The iPhone sheet shows only the host (`AutoFill/CredentialProviderViewController.swift` around the `requestedWebsite` helper), so the row does not show that the page is cleartext.

## Impact

A password or one-time code saved for `https://example.com` can be filled into `http://example.com`. The filled value is visible to anyone on that network, and to any script on the cleartext page. The user has to unlock and, for a password, tap the row. The sheet does not tell them the scheme.

## Suggestion

Require `https` on the saved URI and on the service the system is asking about. Refuse cleartext pages. Show the scheme next to the host in the AutoFill sheet.
