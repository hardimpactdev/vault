# The Chrome passkey check accepts a public-suffix RP ID

- **Severity:** medium
- **Category:** security
- **Location:** `Mac/BrowserPasskeys.swift:28`

## What is wrong

The app accepts an RP ID when it is a valid-looking hostname and the page host equals it or ends with `.{rpID}`:

```swift
guard WebsiteIconDomain.isValid(rpID), host == rpID || host.hasSuffix("." + rpID),
```

`WebsiteIconDomain.isValid` only checks label shape. It does not use `PublicSuffix`, which the login matcher does use. `co.uk` passes. `https://evil.co.uk` therefore passes for RP ID `co.uk`, and so does `https://bank.co.uk`.

The confirmation window shows `request.host` and the WebAuthn user name (`ChromeNativeHost.swift`, `ChromeFillView`). It does not show the RP ID. The user sees the page they are on, not the scope that will be stored.

The official SDK is also asked to validate the RP, via `register` / `authenticate` with `clientData: .webDefault`.

The Mac archive this app links, `Vendor/BitwardenSdk/BitwardenFFI.xcframework/macos-arm64/libbitwarden_uniffi.a`, contains `WebDefault` and the patch string "Standard web client data generated and hashed by the official passkey client." It also contains the mangled symbol `passkey_client::rp_id_verifier::RpIdVerifier<public_suffix::ListProvider<tld_list::TLDList>>::assert_valid_rp_id`, plus `Invalid RP ID`. The iOS slice has `assert_valid_rp_id`, `RpIdVerifier`, and `public_suffix`, and does not contain `WebDefault`. That matches `Scripts/build-bitwarden-sdk.sh`: the iOS binary is the official zip, and the Mac binary is rebuilt with `web-client-data.patch`.

A static archive can keep a function the WebDefault entry never calls. I did not disassemble that call, and I did not run a `co.uk` rejection. If the verifier runs, `https://evil.co.uk` with RP ID `co.uk` fails closed and the Swift suffix check is defense in depth. If it does not, a passkey created on `evil.co.uk` with RP ID `co.uk` can later be offered on `bank.co.uk`. The Swift check is still wrong on its own.

## Impact

The user can approve a passkey whose scope is wider than the site shown in the dialog. Apple's AutoFill path is not affected: it uses the RP ID the system supplies, and the sheet shows that RP ID.

## Suggestion

Reject an RP ID that `PublicSuffix` considers a public suffix, and require the page host's registrable domain to equal the RP ID. Show the RP ID in the Chrome confirmation window, not only the page host.
