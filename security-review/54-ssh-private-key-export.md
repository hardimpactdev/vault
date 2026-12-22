# SSH private-key reveal and copy — 2026-11-04

Saved SSH entries and generated drafts expose Show/Hide private key and Copy
private key. Existing keyed and legacy entries work without migration. Copy does
not require revealing the key and uses VaultClipboard's existing local-only,
concealed, 60-second policy. No file export, plaintext cache or summary field is
added. The normal lock path still clears the owned clipboard.

The saved-entry accessor accepts an item ID and version token, then checks the
current session's item, type, secret-view permission, deletion and reprompt grant.
It also checks encrypted type, deletion/archive dates, revision, partial-data
restrictions and collection view permission. AutoFill scopes and recovery states
are denied. Shared reads use the existing temporary SDK organization client.
The SDK decrypts the selected cipher; no first-party key crypto is added.

Queued creations and replacements use their encrypted queued payload, identified
by queue ID and edit version. Existing drafts must still match the confirmed base
revision. Conflict/uncertain drafts are denied. The accessor checks the displayed
public key/fingerprint, session generation, unchanged cache and current source
after SDK work, then rechecks the queued encrypted key. It cannot return an older
confirmed key beside a pending replacement's public key.

Plaintext is retained only by a revealed field or the existing in-memory editor
draft. Hide, disappearance, source/access changes and inactive/background scene
phases clear the reveal and invalidate late work. Draft generation/cancellation
keeps the existing preparation token and lock/background dismissal. Swift/SDK
string allocations still do not guarantee immediate memory zeroization. The
existing Mac clipboard timer also depends on Vault remaining alive; this change
does not add an operating-system-enforced lifetime after a crash.

Focused tests exercise selected existing/legacy keys, encrypted-cache and summary
privacy, master-password grant/revocation, locked/missing/restricted/stale entries,
encrypted archive/type/access/revision changes, shared collection restrictions,
AutoFill scope, queued replacements/creations, stale/conflict queue states and
late reveal/copy completion after clearing or access revocation.

Public Debug fixtures generate disposable keys with the SDK without loading any
account. Mac captures cover saved and creation fields, hidden/revealed, in light
and dark. iPhone/iPad captures were not taken. Simulator tests do
not prove physical-device layout, clipboard expiry, biometrics or cross-device
acceptance.
