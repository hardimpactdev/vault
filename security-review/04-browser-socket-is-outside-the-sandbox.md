# 04 — Browser socket location in the Mac sandbox

**Closed.** The original review assumed that the signed app resolved
`homeDirectoryForCurrentUser` to the user's real home. The sandbox resolves
it to the app container. The production socket is
`~/Library/Containers/com.nckrtl.vault.mac/Data/.vault-bridge/s`.
The standalone Chrome helper uses that explicit path. The app and its
same-binary relay use the sandbox home. No home-directory exception is needed.

`VaultLocalSocket` checks the owner, type and permissions of the directory
(mode `0700`) and creates the socket with mode `0600`. It refuses symlinks,
regular files and replacement of a live listener. File permissions alone
do not establish trust. The endpoints verify the user, socket audit token,
signing requirement and code hash.

`MacSessionBridge` distinguishes the exact embedded Chrome helper from
the Vault relay. For the latter, Vault also verifies the running parent.
The authenticated connection selects the protocol before any client frame
is dispatched. A diagnostic probe can only receive the fixed ready reply.

Safari and the native passkey provider use distinct App Group sockets.
Each accepts only its own signed embedded extension. All three listeners
share limits, timeouts and cleanup. Safari accepts requests up to 16 KiB.
The other two accept up to 64 KiB.

See [the Mac host review](62-mac-host-and-passkey-flow.md).
