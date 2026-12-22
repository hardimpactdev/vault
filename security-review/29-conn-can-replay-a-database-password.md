# A Conn client can replay a database password and reset the idle lock

**Resolved for public release.** Every database password release requires a separate native confirmation. Conn starts off. See [62](62-mac-host-and-passkey-flow.md). The original report follows.

- **Severity:** medium
- **Category:** security
- **Location:** `Mac/ChromeNativeHost.swift:223`

## What is wrong

Once the Mac session is unlocked, `database-credential` returns the password with no second prompt. Each release also counts as activity:

```swift
} else if let item = items.first(where: { $0.id == request.itemID }), let connection = item.database {
    MacVaultCoordinator.shared.activity()
    finish(response: ChromeFillResponse(id: request.id, status: "ok", itemID: item.id,
        database: ChromeFillResponse.Database(item, connection: connection, includePassword: true)))
}
```

`activity()` sets `lastActivity = .now` (`MacVaultCoordinator.swift:90`). The 5, 15, and 60 minute policies then start over. The request `id` is a client-chosen UUID (`ChromeProtocol.swift:72`). There is no nonce, no per-release confirmation, and no binding to a previous list response. A new Conn process can send the same item id again.

The parent check in finding 08 still applies. The list response still omits the password. Reprompt items are excluded by `VaultDatabaseRequest.eligible`.

## Impact

A Conn client that can open the bridge once can read a database password on every later invocation for as long as the vault stays unlocked, and those reads keep a timed lock from firing. A changed host or password in a synced item is released on the next call with no confirmation. This is narrower than finding 01, which is any same-user process on the SSH socket. It is the database path those findings do not cover.

## Suggestion

Require an explicit confirmation for `database-credential`, or bind it to a single-use id issued by the list response. Do not call `activity()` for a secret release. Stop honoring the request after lock even if the process is still connected.
