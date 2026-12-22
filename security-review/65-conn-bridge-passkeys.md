# 65 — Passkeys for Conn's browser (`Vault --conn-bridge`)

Conn's GPUI desktop browser signs in with and creates
passkeys that Vault holds. Vault is the authenticator itself, as it is for the Chrome
extension, so Conn needs no Apple browser-passkey entitlement.

## Request (Conn relay only)

One JSON message on the existing Conn bridge framing:

```json
{ "version": 1, "id": "<UUID>", "kind": "passkey",
  "mode": "passkey-create" | "passkey-get",
  "url": "<exact https top-frame URL>",
  "options": "<JSON string {publicKey: …} in the Chrome extension's wire format>",
  "anchor": { "x": 0, "y": 0, "width": 0, "height": 0 }   // optional, placement only }
```

### `anchor` (optional, placement only)

Where Conn's browser content sits on screen, so Vault's panel opens at its top-right corner
over the browser instead of at the top centre of the screen.

- **Coordinates.** AppKit global screen coordinates, in points (not pixels; Retina scale
  does not apply). The origin is the bottom-left corner of the primary display, `y` grows
  upward, and `(x, y)` is the rect's bottom-left corner. This is `NSWindow.frame`'s space.
  A display left of or below the primary one has negative values.
- **Validation (Vault).** All four are finite JSON numbers, none larger than 100,000 in
  magnitude, and `width` and `height` are above zero. At placement time the rect must also
  overlap a display with a positive area. A wrong type, an unknown inner field, a bad number or a
  rect off every display is **dropped**, never an error: the request goes on and the panel opens
  at the top centre, as before. An unknown field at the top level still refuses the request.
- **Placement.** The window's top-right corner sits 12 pt in from the anchor's top and right
  edges, on whole points, clamped to the visible frame (menu bar and Dock stay clear) of the
  display that holds most of the anchor. The window keeps its level (floating), so it stays
  above Conn. The sign-in panel and the creation window (and the unlock before it) use the same rule.
  The top-right corner stays put as the panel grows; the panel grows downward.
- **Not a security input.** The anchor is read after the request passed `hasValidEnvelope`
  and `BrowserPasskeyRequest`, and nothing reads it but the placement code. It does not touch the
  origin, the RP ID, the user check, the 60-second window or the reply. A page cannot send it: it
  comes from Conn's own bridge message. A same-user process that can already drive the request
  (see Limits) can place the panel where it likes, and could already ask for any ceremony.

- The Chrome relay refuses it: Chrome requests carry no `kind`, and the Chrome relay
  requires `kind == nil`. The Conn relay refuses Chrome's own passkey form (no `kind`).
- The relay checks the shape (`VaultPasskeyRequest.hasValidEnvelope`): version 1, a UUID,
  the kind, the mode, `url` ≤ 8192 bytes, `options` ≤ 12,000 bytes, and **no unknown
  field**. The app then validates the content again with `BrowserPasskeyRequest`, the same
  code the Chrome path uses, before it shows, unlocks or reads anything: HTTPS only, no
  user info, the RP ID is the URL's host or a registrable parent and never a public suffix
  (finding 10), a 16–1024-byte challenge, at most 64 credential IDs, ES256 for creation,
  no extension but `credProps`, attestation `none`.
- A request that passes the shape but not the content gets a typed error and no UI:
  `SecurityError` (page URL or RP ID) or `NotSupportedError` (options).
- Conn promises that `url` is the real frame URL from the browser engine. Vault does not
  rely on that for the origin: it is built from `url` alone (scheme, host, port). Nothing
  inside `options` can name an origin, and the SDK builds `clientDataJSON` from it.

## Reply

Vault reuses the Chrome host's reply shape, `ChromeFillResponse`, with one added field:

- Success: `{ "id": "<same UUID>", "status": "ok", "passkey": "<JSON string>" }`. The
  string holds the credential in the Chrome extension's wire format
  (`id`, `rawId`, `type`, `authenticatorAttachment`, `clientExtensionResults`, `response`
  with base64url `clientDataJSON`, `attestationObject` (creation) or `authenticatorData`,
  `signature`, `userHandle` (sign-in), and `transports`, `publicKey`, `publicKeyAlgorithm`
  (creation)).
- Failure: `{ "id": …, "status": "error", "error": "<name>", "message": "<short text>" }`,
  with `error` one of `NotAllowedError`, `InvalidStateError`, `NotSupportedError`,
  `SecurityError`, `AbortError`.

The Chrome statuses `cancelled`, `locked` and `fallback` never reach Conn on this
request: Conn gets `NotAllowedError` for a cancel, a close, a lock, a timeout and a
missing passkey, and `InvalidStateError` when the site excludes a passkey Vault holds.

## User verification, every time

The integration must be enabled in Mac Settings. Release accepts only the
production Conn identity. The relay and app still verify the caller and
request. Every Conn assertion and creation requires fresh authentication,
even when the website asks for preferred or discouraged verification.

- Locked: the unlock in the panel is that check. The ceremony then signs or creates with no
  second prompt, for 60 seconds.
- Already unlocked: the panel asks. Touch ID is the default; "Use master password" is one
  click away; the password is checked by the SDK (`verifyMasterPassword`). Cancelling the
  check does not lock Vault.
- The SDK is never called until the check passes. The `verified` guard that the SDK calls
  back also fails when the check is older than 60 seconds, the panel is not on screen, or
  Vault locked.
- The panel never signs while hidden. It has no browser tab: it stands alone, at the top-right
  of Conn's browser content when the request has an `anchor` and otherwise at the top centre of
  the screen under the pointer, and is current while its window is on screen.
  Chrome's document round trip (`panel-confirm`) has no counterpart.
- With several matches nothing signs before the user picks one. With one match the panel
  shows it and asks Touch ID at once, since that Touch ID is the user's action.

## Limits

- A same-user process that can run code inside the Conn app can still drive this request
  (finding 08 and V1). The relay's parent checks are unchanged.
- The panel names the app traced from the relay's parent, the site and the account. A
  hostile page that Conn lets call `navigator.credentials` can open the panel, and the user
  can still approve it. The origin shown is the one Conn reports.
- Creation saves to the chosen or new login through the existing registration path
  (revision check, encrypted-cache verification, no retry of an interrupted write).
- No live Conn, relying party, Touch ID sensor or Mac was used. The tests use public
  fixtures. Conn needs a Vault build that includes this change.

## Tests

`MacTests/ConnPasskeyRequestTests.swift`: relay acceptance and refusal in both directions,
unknown fields, the envelope limits, http and other URLs, RP mismatch, public suffixes,
malformed and unsupported options, origin derivation, reply shapes.
The anchor (build 138): `ConnPasskeyRequestTests` covers a valid anchor, each invalid form
dropping without refusing the request, the anchor changing no check, and `ConnPasskeyPlacement`
(corner and inset, display choice, clamping, rounding, fallback). `ConnPasskeyCeremonyTests` shows the
sign-in panel and the creation window at the anchor's corner and the fallback for an anchor off every screen.

`MacTests/ConnPasskeyCeremonyTests.swift`: the framed request to the framed reply for both
modes, one Touch ID per sign-in and creation, the failed check, the master password, the
locked unlock as the check, cancel, close, lock, a second message, refused requests that
show nothing, `InvalidStateError`, and the standalone panel.
