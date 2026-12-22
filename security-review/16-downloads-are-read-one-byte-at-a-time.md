# Attachment and icon bodies are copied one byte at a time

- **Severity:** medium
- **Category:** performance
- **Location:** `Shared/VaultAPI.swift:133`

## What is wrong

`URLSession.bytes` yields a `UInt8`. Both downloads append that byte in a Swift loop and check cancellation on every byte:

```swift
for try await byte in bytes {
    try Task.checkCancellation()
    guard data.count < Self.attachmentLimit else { throw ... }
    data.append(byte)
}
```

Attachments are capped at 10 MiB. Icons are capped at 256 KiB. The resource timeout is 60 seconds. `readAttachment` holds `VaultSession.busy` for the whole transfer, so sync, save, and a second download wait.

The size cap is enforced, and the bytes are not written to a file. That part is sound.

## Impact

A normal attachment is on the order of ten million loop iterations. It can miss the 60 second timeout on a large file, or freeze the session behind `busy`, even though 10 MiB is an acceptable size. Icons in the Chrome picker are slower than they need to be for the same reason.

## Suggestion

Read fixed chunks, for example 64 KiB, and append those slices. Keep the running cap and the "do not follow redirects" rule.
