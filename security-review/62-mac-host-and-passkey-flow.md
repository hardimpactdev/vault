# Mac host fixes and the unlocked passkey rule — 2026-11-10

From the 2026-11-10 review: findings V1, V6, V7, V8 and four Lows.

## Public release rules, 2026-12-12

**H3 (updated 2026-12-16).** A page can start a request. For one match,
Chrome's Vault panel can select the identity and ask for Touch ID. Signing
without a row click requires fresh verification in this ceremony, even for
optional UV. A fresh unlock in the sign-in panel can confirm one match.
Joining another unlock cannot. Creation always requires a native save choice.
The HTTPS, RP, public suffix, challenge, allowed ID, session generation and
Chrome document nonce checks remain.

The SDK callbacks report presence after the native action. Only a fresh
biometric or master-password check for this ceremony sets UV. Chrome checks
`userVerification` for assertions and `authenticatorSelection.userVerification`
for creation. Required requests verify before SDK work and fail without proof.
After a row click, preferred and discouraged requests need no extra prompt.
A desktop proof expires after 60 seconds. Conn always requires that proof.

The pinned SDK web client rejects unverified `preferred` requests with
`AuthenticatorError(43)`. When proof is absent, Vault resolves the optional
preference (including the WebAuthn default) to `discouraged` before calling
the SDK. It preserves required verification and the other options. The SDK
constructs and signs the data. The tests verify the resulting flags and signatures.

Mac AutoFill requests interaction for every passkey. Required verification
uses a new local provider session. Optional requests may use the signed desktop
bridge after explicit selection, with UV clear. The offer binds the preference.
iOS unlocks a separate session for each request.

**M4.** Conn starts off. Release requires a running, fully launched production
app signed as `com.nckrtl.conn` by team `9SVJ4SYB9B`. Release requires
Developer ID or App Store validation. Debug also allows Apple Development
and `com.nckrtl.conn.dev`. Both entitlement files omit temporary sandbox
exceptions. The release checker examines every Mach-O, each architecture's
signed entitlements and the embedded LaunchAgent definition.

### Connected apps and transport

Conn is the sole built-in integration. Vault reads its opt-in from its own
persistent preferences domain and migrates `connIntegrationEnabled` once.
Each launch and switch change gives Conn a fresh authorization generation.
[Phase 3B](../CONNECTED_APPS.md) adds separate account-bound XPC pairings.
Neither pairing nor stored data can grant Conn's capabilities to another
client. Launch arguments and App Group preferences cannot enroll clients.

The public command and framed JSON are unchanged. The signed Vault relay
checks its parent by audit token, code requirement and GUI process state.
On the private socket it sends that token before forwarding client bytes.
The desktop verifies the exact relay, parent relationship, live code and
signer. The embedded Chrome helper has its own code hash and verifies Chrome
itself. The legacy Chrome invocation also requires a signed Chrome parent.

`AuthenticatedConnection` selects the protocol. Chrome accepts only browser
frames without a kind, including follow-up selections and panel messages.
A connected app can send one typed request. The desktop checks the specific
capability before unlocking or showing UI. A missing kind cannot select Chrome.
The probe cannot enter either protocol. Safari retains its document and
origin checks on a separate socket. The native provider has its own socket.

The opt-in permits metadata lists, including matching usernames and optional
login icons. A selected username, password, one-time code or database password
requires **Share once**. The prompt names the app, account and destination.
The in-memory offer binds the app and authorization generation, connection,
request ID, capability, unlocked session, item, destination and revision.
Vault consumes it once and resolves the target again before release.
Changes to the cache or items invalidate it even if the visible text is
unchanged. Lock, revocation, account change, disconnect, cancellation,
timeout and disabling access end the request. Re-enabling cannot revive it.
A process driving the signed app can still request metadata and cause prompts.

`PasskeyCeremonyPolicy` keeps Chrome's live panel confirmation and document
nonce separate from trusted browser apps. Only the trusted-browser passkey
capability permits a standalone ceremony. Each such ceremony needs fresh
verification, even for an optional website request. An anchor affects window
placement only. The session, grant and proof are checked through SDK work.

### Phase 3A. XPC on macOS 26 and later

Vault registers `group.com.nckrtl.vault.connected-apps.plist` from
`Contents/Library/LaunchAgents` with `SMAppService.agent` on opt-in. The
Mach name uses the provisioned group `group.com.nckrtl.vault`. The job runs
`Contents/MacOS/Vault --connected-apps-agent` on demand. It checks in with
launchd and holds the desktop's anonymous XPC endpoint in memory. Publication
requires the same Vault code-directory hash in both directions. Release
requires Developer ID or App Store validation for both processes, including
when the build passes the internal Apple Development packaging check. The desktop
disconnect removes the endpoint. The job exits within ten seconds without
a publisher. It opens no vault session and receives no credential requests.

**Client contract**

1. Connect to `group.com.nckrtl.vault.connected-apps` with
   `XPCSession(machService:)`. A sandboxed client needs access to the App
   Group. Pin Vault on this session and the endpoint session before activation.
   Use team `9SVJ4SYB9B`, signing ID `com.nckrtl.vault.mac` and the allowed
   validation categories. Treat a missing endpoint or failed check as offline.
2. Send a Codable `Discovery(version: 1, endpoint: nil)` with a reply handler.
   The reply has the same shape. Its endpoint is an optional `XPCEndpoint`.
   Open a fresh session to that endpoint for each call. The desktop owns all
   subsequent checks, UI and results.
3. Install an incoming message handler. Send a one-way Codable `Frame` with
   one `payload: Data` field containing the existing UTF-8 JSON, up to 64 KiB,
   without the socket length header. Answer the empty XPC dictionary challenge
   immediately with an empty Codable struct. Vault reads only the kernel
   connection metadata on that reply. The result arrives as a separate one-way
   `Frame` carrying the existing JSON reply. Cancel the session on receipt or
   abandonment. A second request cancels the first. Holding a request's native
   reply open across consent can delay the disconnect callback.

The listener restricts teams, signing IDs and validation categories. Vault checks
`senderSatisfies` against the enabled catalog for every request, before decoding
the payload. It obtains the same-user process from the challenge reply, verifies
the live audit token against that same signer and enforces the GUI policy.
Conn in Electron script mode fails the regular, fully launched app check.
The desktop rechecks the token and execution policy before release. Generic
interpreters are ineligible. A PID or claimed identity in client data grants
nothing. On the socket and XPC paths, the signing ID must be present before
Security evaluates the full team, ID and category requirement. A client does
not need an embedded team entitlement.

The XPC app snapshot, protocol, capabilities, consent and history all use
the same broker as the relay. The service bounds in-flight calls to eight.
Lock, account revocation, a change in app access, disconnect and quit retire
pending requests, including identity checks. API calls do not record
activity. The Phase 3A contract above still applies to Conn. For pairing
and interactive selection, see the [Phase 3B client contract](../CONNECTED_APPS.md).
A verified identity claim alone grants no access.

## Other review fixes

**V7.** `respondLogin` no longer calls `noteActivity()`. A Conn website-password,
username or code release never restarts the idle lock, as note 29 did for databases.

**V6.** A guessed SSH requester provides a display hint only. Every signature
needs its own approval, including requests from a known app.

**V8.** Safari on the Mac unlocks the shared desktop session with a request-owned
`VaultUnlockRequest`. Cancel with no open offers, the 60-second expiry, a lock and
a revocation epoch cancel it; a fill, generated password or save keeps it. The
broker owns only an unlock it started, so an existing unlocked session is never
locked. A Safari request is one socket frame, so there is no separate disconnect
event: a closed picker sends cancel, and the expiry covers a lost cancel. A Mac
without Touch ID for Vault now reads: "Unlock Vault in its window, then try again.
Touch ID from Safari needs biometric unlock in Vault's settings."

**Low, stale `ownsUnlock`.** A Chrome or Conn request owns an unlock only after its
own unlock succeeded. A failed attempt owns nothing, so closing it never locks a
session another flow unlocked.

**Low, empty Conn lists.** A `list-login` or `list-database` reply that offers
nothing no longer keeps the request's own unlock.

**Low, access history.** Recent access stores a typed client, operation,
outcome and time in the app's own defaults. It retains verified signer
metadata when available. Legacy unlock events remain unlocks. Old SSH
traces carry no proof of identity. The system sheet is labeled **macOS
passkey sheet**. Chrome and Safari fills, connected app field requests
and passkey completions are distinct from unlocks. A successful write means
that Vault released the reply to its peer. It does not show that a website
used it. Requests, account labels, origins, destinations, credentials, paths
and command chains are excluded from history.

## Historical checks for the November build

Tests (build VM, the steps of `Scripts/test-vm.sh`, own simulators):
- Mac: 406 tests, 3 skipped. In the full run 3 assertions failed, all in
  `ChromePasskeyPanelTests.testBrowserPopupWindowsKeepThePanelOnScreen`, because another VaultStudio instance was the front app. That class (9 tests) then
  passed in a rerun with the GUI lock held. The script stops after the Mac step,
  so its later steps ran with the same commands.
- Rust SSH agent 171 + 6 passed; OpenSSH two-hop forwarding passed; iPhone 283 and
  iPad 283 passed; Chrome and Safari extension tests 146 passed.

Current coverage includes native selection, unlock ownership, UV policy,
SDK signatures, session changes, Conn default denial and one-shot approvals.
See [the remediation record](REMEDIATION.md).

Captures: Studio `chrome-passkey`, 11 states in light and dark, inspected.

Live checks in the build VM:
- **V1:** with a signed `com.nckrtl.conn` build (team 9SVJ4SYB9B, fuses on) placed
  in `/Applications` for the check, the relay spawned from Conn's real Electron main
  process (driven through its inspector) started and Vault answered `unlocked`. The
  same binary in `ELECTRON_RUN_AS_NODE` mode, run directly or through LaunchServices
  (`open --env`), was refused with `parent-not-app`. The copy was removed afterwards.
- **Passkeys, real Chrome 157 + unpacked extension + bridge demo:** an unlocked
  passive offer showed "Choose an identity" with no prompt and did not sign; a
  click went straight to the sign step. A lock closed an open panel. Locked, the
  panel asked once (master password; no sensor in the VM), then the sole match
  went straight to signing with no second prompt.
- **SSH:** with a public test key and a local sshd, two signatures from the same
  traced app: the first waited for the prompt (2 s fixture approval), the second
  used the per-app approval (0 s). Same for a second app (python3).

Not proved live: the explicit sole-match path in real Chrome. webauthn.io's
Authenticate click reached Vault as a passive request (`browser-content.js` saw no
fresh page gesture), so the panel waited for a click, which is the safe outcome.
The extension's gesture handling belongs to the extension slice.

## Limits

- No physical Touch ID. The VM has no sensor; the live checks use the master
  password path with the public fixture password, and tests use injected seams.
- The live passkey check uses the bridge demo: it reaches the SDK sign step
  (`demo-assert` in `relay-status`) but never signs.
- V1 raises the bar only, as described above. Turning Conn's fuses off is a Conn change.
