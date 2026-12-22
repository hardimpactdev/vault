# GitHub browser compatibility and sole passkey selection — build 94

This build report is historical. [The current passkey rules](62-mac-host-and-passkey-flow.md)
require a native action even for one match.

GitHub's public WebAuthn JSON ponyfill replaces the returned credential's toJSON
method before sending it to its server. Vault constructed that method as a read-only
property. Reproducing the same assignment in a strict browser fixture throws:
`TypeError: Cannot assign to read only property 'toJSON' of object '#<PublicKeyCredential>'`.
The failure precedes server submission; correct SDK signature fixtures did not catch it.

Public source inspected without an account or cookies on 2026-10-14:
https://github.githubassets.com/assets/d0k-6a83880d3dcec150.js
The ponyfill assigns `t.toJSON = () => o(a, b, t)` after navigator.credentials.get.
Chrome extension 0.24.2 makes that method writable and configurable. The regression
replaces it and serializes a signed credential. Extension reload and page refresh
are both required: an existing document retains its injected closure.

An explicit Chrome or native Mac assertion with one matching credential selects it
automatically. Multiple matching credentials still need selection. A passive Chrome
conditional request still waits for a trusted notice click. The existing RP, allowed
credential, user handle, access, revision and authenticated-session checks remain.
Local native fallback also selects one credential after successful unlock and load.
Registration consent and destination selection remain explicit.

A failed automatic Chrome signature opens the existing error window. Native and
Chrome requests remain open while signing or saving fails; successful completion
hands the credential to the browser. Generic WebAuthn has no relying-party server
acceptance callback to the credential provider. Apple's sheet completion is OS-owned.
This change cannot keep that sheet open until GitHub accepts the login, and does not
infer acceptance from URL changes or observe authentication traffic.

Verification uses only public SDK/encrypted fixtures. The signed Mac bridge test
feeds an explicit framed request with one matching credential, requires automatic
completion, independently verifies its returned signature and checks that the
session stays unlocked. The full release suites and existing demo view captures
remain separate from live GitHub and physical/cross-device acceptance.
