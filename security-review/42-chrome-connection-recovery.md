# Chrome native connection recovery

Chrome's inline session previously stopped on a native disconnect, discarded
`runtime.lastError.message`, stopped shared-unlock polling after one transport
failure, and accepted Unlock only after its cached port became null. Its content
script attempted worker reconnection once, immediately. These gaps made a
transient failure persist in the visible card.

In a test VM, signed Google Chrome reproduced
`Native host has exited`. The original sandboxed Vault relay obtained the parent
audit token, but `SecCodeCopyGuestWithAttributes` returned -100001 when resolving
Chrome's code. A dedicated nonsandboxed signed helper authenticated that same
Chrome process and completed the request. This demonstrates a real failure mode;
it does not establish that every reported failure had this exact cause.

`VaultChromeBridge` contains only framing, code-signature checks and socket relay
code. It has no SDK, Keychain, app-group or vault-data entitlements. It checks the
exact extension origin, authenticates Chrome's audit token and signature, and
checks the parent token again for subsequent frames. It never instantiates
NSApplication, so a stdio relay cannot register as the GUI app during cold launch.

The sandboxed app checks the peer's UID, kernel audit token, identifier/team and
the code hash of its exact embedded helper. The helper authenticates the exact
containing app's signed code hash. The existing Conn same-executable path remains.
No crypto, vault cache, Keychain group, entitlement or data-format changes occur.
The helper starts the containing app only when the listener is unavailable. A
signature/build mismatch fails closed with a precise response; it never opens a
second vault session. The installer already quits the exact old GUI process.

Inline metadata reconnects with backoff, always rechecking document and picker
visibility. Unlock revokes the old port and choices. A pending selection is never
replayed. Probe retries are read-only; saves, passkeys, fills and unlock prompts
remain explicit. Native hosts have a hard deadline and exit when either endpoint
closes. Worker recovery recreates the protected iframe with bounded backoff.

Verification evidence and acceptance limits are recorded with the delivery.
The public bridge fixture uses an isolated socket and in-memory demo entries;
SIGUSR1/2 lock/unlock that fixture without Keychain or server access. It is Debug
only. The nonsandboxed helper retains its production parent and socket checks.

Delivery validation: 115 Chrome/Safari tests pass; the four signed
MacSessionBridgeTests pass inside the build VM. VM Chrome reproduces the sandboxed
parent-signature lookup failure and succeeds with the helper. The same Chrome
process recovers after killing the fixture app, locking/unlocking it, and making
the native host temporarily unavailable. It also recovers after replacing the
fixture app, natural worker suspension after leaving the login page, and a forced
worker stop while the picker is open. The Chrome process stayed the same. Final
fixture selections delivered both expected public fields in light and dark.
An old process relaunched during a manual replacement was rejected by the exact
code-hash guard; quitting that old process and retrying recovered without a Chrome
restart. The installer quits the old main process before replacement.
Light/dark captures were inspected. This does not claim a real account unlock or server acceptance.

Built with Xcode 27.0 (27A266a), SDK build 26A425, automatic provisioning.
Compatibility checks preserve the main app and both extensions' entitlements,
designated requirements, profile UUIDs and team-prefixed Keychain groups. Their
only Info.plist difference is build 102 to 103. The new helper is signed with the
same team and has only its application-identifier entitlement.
