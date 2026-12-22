# Native passkey session and sizing — build 93

A 2026-10-14 report showed Apple's Save a passkey prompt followed by Vault's native Mac provider, with an existing login selected as the destination, so the destination fix was active. A later GitHub two-factor sign-in reported Authentication failed; the report does not establish why GitHub rejected the ceremony.

## Findings and changes

- The native provider reserved 420 × 460 points, imposed a 420-point minimum
  height and pushed its footer down with a spacer. Its view now fits content and
  forwards the hosting controller's preferred size to macOS as the state changes.
  Apple's own Save a passkey prompt and outer sheet placement remain OS-owned.
- The provider made a fresh SDK session for every request. It now asks the desktop
  session through a separate App Group socket, accepting only the exact embedded
  AutoFill extension's audit token, designated requirement and code hash. The
  extension verifies the exact containing app in return. Safari's socket stays
  separate. No account token, unlock key or private signing key crosses the bridge.
- The public release requires interaction even for one system-selected
  identity. The desktop bridge can handle preferred or discouraged verification
  after a user selection, with the verified bit clear. Required verification
  uses the provider’s own fresh unlock. See [62](62-mac-host-and-passkey-flow.md).
- Offers carry public metadata only. A random token binds the complete RP, client
  data hash, allowed credentials, user handle, registration options and displayed
  destination revisions. Offers expire after two minutes and are single-use.
  Session generation checks reject offers after lock, sign-out or account change.
  Assertions re-read the credential and reject a changed revision. Registration uses
  the existing fresh-sync, revision, SDK encryption, response/cache verification and
  uncertain-write recovery path. It still appends rather than replacing credentials.
- Native registration writes can precede desktop notification delivery. Passkey
  listing now reads the latest confirmed encrypted cache and decrypts it with the
  current SDK session before selection. Account/key mismatches lock the session.
  No network sync, plaintext persistence or real-data inspection is added.

## Verification and limits

Public SDK fixtures cover native registration followed by a Chrome assertion shaped
like GitHub's two-factor request. CryptoKit independently verifies the signature
against the public key from native registration, RP hash, flags, user handle,
credential ID, client-data type/origin/challenge and the allowed credential list.
This round trip passes; it does not reproduce GitHub's actual rejection.

Broker tests cover unlocked-session reuse, replay, changed challenge, expiry,
unlisted destinations, checked existing-entry registration and lock revocation.
A separate test reproduces a desktop cache missing a new native registration;
listing imports the provider's confirmed cache without a write or another unlock.
The existing authenticated-socket and signed-extension build checks also run.

The known Apple suggestion-store simulator XPC
hang stays excluded. Provider busy/unlock/create views and the shared destination
control use public demo captures. No live GitHub account, vault item, biometric
ceremony or physical device is exercised. Native OS handoff and a fresh GitHub
sign-in remain manual acceptance requirements; the authentication failure must
remain open until one succeeds or provides narrower evidence.
