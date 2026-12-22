# Native messages are rejected at 16 KiB while the protocol allows 64 KiB

- **Severity:** medium
- **Category:** reliability
- **Location:** `Mac/ChromeProtocol.swift:148`

## What is wrong

`ChromeFraming.limit` is 64 KiB, and replies are read with that limit. The request reader defaults to 16 KiB:

```swift
static func read(from input: FileHandle, maxSize: Int = 16 * 1024) throws -> Data
```

The relay uses that default for every frame from Chrome (`ChromeNativeHost.run`). The session uses it for the first request too.

The extension allows a passkey `options` string of 12,000 characters and a page URL up to 8,192 bytes (`ChromeFillRequest.isValid`). Those two fields alone can exceed 16 KiB before the JSON wrapper.

## Impact

A real WebAuthn request with a long `excludeCredentials` or `allowCredentials` list, or a long URL, is dropped as `fileReadTooLarge`. The user sees a cancelled passkey or a generic fill error. The failure is on the safe side. It is still a broken passkey for some sites.

## Suggestion

Read requests with `ChromeFraming.limit` (64 KiB), and reject anything larger in one place. Keep the extension's own 12,000 character cap only if the framed JSON still fits.
