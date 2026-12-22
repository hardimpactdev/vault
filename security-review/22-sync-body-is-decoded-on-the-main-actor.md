# The full sync body is decoded on the main actor, with no size cap

- **Severity:** low
- **Category:** performance
- **Location:** `Shared/VaultSession.swift:206`

## What is wrong

`VaultSession` is `@MainActor`. After `api.sync`, login, refresh, password save, and passkey registration all run `JSONDecoder().decode(SyncResponse.self, from: raw)` on that actor. Decrypt then hops to `Task.detached`. Unlock of an existing cache already parses off the main actor via `cache.response()`.

`VaultAPI.request` uses `session.data` and does not limit the body. A sync is accepted at whatever size the server sends, then decoded on the UI thread.

## Impact

A large vault, or a hostile server the user has signed in to, hitches the Mac and iPhone UI on every refresh. The cipher decrypt itself is already bounded to four workers in `VaultReader`. The decode step is not.

## Suggestion

Decode `SyncResponse` inside the detached task, and reject a sync body over a fixed limit before decoding.
