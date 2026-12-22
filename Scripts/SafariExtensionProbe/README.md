# iOS WebKit extension integration probe

`./Scripts/SafariExtensionProbe/build.sh [disconnect-twice]` creates a simulator
app in /tmp. Install the printed app path and launch bundle
`com.nckrtl.vault-extension-probe` with `simctl launch --console-pty` for logs.

This uses **WKWebExtensionController**, the production packaged Safari extension,
and real WebKit content worlds, cross-origin iframe, ports, sender metadata and
page messaging. The native-message delegate starts in a synthetic locked state. It never loads the Bitwarden SDK, Keychain, App Group or any user account.
It uses a nonpersistent browser data store. The extension is permitted only in
this disposable test browser, on example.com; private-data access is required for
WebKit to inject into its nonpersistent web view, not enabled in Safari.

The probe loads example.com and replaces its displayed body with a dummy password
field. Tap the field. In normal mode a complete Unlock Vault button should appear,
aligned to the field. In disconnect-twice mode the first two background ports are
intentionally disconnected without a dismiss message. Expect exactly one automatic
reconnection, then a complete Connection interrupted / Try again panel. Tap Try
again: a third connection should succeed and show Unlock Vault. It must not loop.

This verifies the real WebKit extension transport and layout with mock native
responses. It does not prove Safari process lifetime, native SafariServices request
handling, Face ID or user credential filling. Test-only fault injection changes
only the copied /tmp background.js, never packaged production resources.

## Populated-list sizing

Use `build.sh suggestions` for six public dummy accounts after tapping Unlock
Vault. Use `build.sh suggestions-no-page-resize` to discard page-message resize
notifications while retaining the authenticated extension-port route. The picker
must still grow to 292 CSS pixels (if space allows), showing five complete rows
with the sixth scrollable. No biometric prompt or credential fill is performed.
To reproduce the old failure, disable the connected resize block in the copied
/tmp picker.js as well: the same populated list stays at 60 pixels. This is a
fault-injection model of lost sizing messages, not proof of the exact reason Safari
on a physical phone lost them.
