# The Conn and Chrome relays authenticate their parent by PID

- **Severity:** medium
- **Category:** security
- **Location:** `Mac/ChromeNativeHost.swift:35`

## What is wrong

The relay decides who may talk to it with `getppid()` and `kSecGuestAttributePid`:

```swift
guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: pid] as CFDictionary, [], &code) == errSecSuccess,
```

Chrome must be `com.google.Chrome` with team `EQHXZ8M8AV`. Conn must be `com.nckrtl.conn` with team `9SVJ4SYB9B`. The check runs once, at start. Later frames are copied to the session socket without a second parent check.

The session socket itself is stricter. `VaultLocalSocket.trusted` uses `LOCAL_PEERTOKEN` and compares the peer's code hash with this binary. That check is satisfied by the relay, because the relay is this binary. The parent PID check is the only thing that stops some other same-user process from launching `Vault --conn-bridge` and asking for a database password.

PID checks are racy. The parent can exit and the kernel can reuse the PID before `SecCodeCheckValidity` runs. Apple's recommended value for this is an audit token, which the socket path already uses.

## Impact

A successful race lets a process that is not Conn receive `database-credential`, including the password. The same race against Chrome's team id would let a process that is not Chrome open a fill session. The window is small. The impact is a vault password.

## Suggestion

Identify the parent with an audit token, or with the responsible-pid API, and pass that token to `SecCodeCopyGuestWithAttributes`. Re-check the peer on the session socket per connection, which already happens, and reject a relay whose parent check was not based on a stable token.
