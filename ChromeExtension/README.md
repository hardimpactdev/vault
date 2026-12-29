# Vault for Chrome 0.27.0

Click the Vault toolbar icon and choose **Enable inline suggestions** (also
available in Options). Chrome asks for optional access to HTTPS websites. The
already-open login page activates immediately; no page reload is required.
Focus a username or password field to see a compact list of matching entries.
Vault shares the Mac app's unlock session. If already unlocked, entries appear
without another prompt. Otherwise, a single Unlock Vault row starts Touch ID.
Exact website matches appear before related websites; the recent account ranks
first within its group. The list shows up to 40 matches with local key icons.
No account icon is fetched from another website. ArrowDown enters the list;
Escape, clicking elsewhere or tabbing to another control dismisses it.

On a verification-code page, Vault automatically uses the account actually filled
in that tab and exact origin within five minutes when the Mac app is unlocked.
Passive code requests never trigger Touch ID. When locked, an explicit Unlock row is
shown. Unlocking continues with that same account without another account picker.
If its code is missing or unusable, Vault offers manual choices without a second
biometric prompt. There is no guessed account or repeated prompt loop. The code
field must be visible, empty and recognisable. Focus it to choose manually
when automatic filling is unavailable. Vault can submit a verification-code
form after filling it if the submit action is safe and unambiguous.

Selecting a login fills and submits a recognised login form when its submit action
is unambiguous and safe. For a username-first flow, the selected account, or the
username you typed and submitted, continues once into the empty password step on the
same origin within five minutes. This needs an unlocked Vault, exactly one login of
that website with the username, and a page that shows that account and no other.
Otherwise the password list opens. The password step submits and its OTP follows
automatically while Vault is unlocked.
No account is guessed, existing passwords are not replaced automatically, and
ambiguous submit controls leave the form filled for manual submission.

The toolbar button and Command-Shift-L still work without optional website
access. Right-click editable fields for explicit login/code fill or Choose
another account. Shortcuts can be changed at chrome://extensions/shortcuts.
If another extension owns Command-Shift-L, use the toolbar or assign another key.

## Local installation

1. Build/install the signed VaultMac target at `/Applications/Vault.app`.
2. Run `python3 Scripts/install-chrome-bridge.py` from the project root.
3. In Chrome's extension manager, enable Developer mode and Load unpacked:
   `<your Vault checkout>/ChromeExtension`.
4. Verify ID `bkpcobbgfbhdaphcoahmbbnkjcpaomgj` and pin Vault to the toolbar.
5. Sign in/sync and enable Touch ID in the Mac app. Chrome uses that app's session.
6. Enable inline suggestions through the Vault toolbar. Accept Chrome's optional
   HTTPS permission if you want suggestions inside forms.

The unpacked ID is tied to this exact directory. If you move it, update the
extension origin in `Native/ChromeBridge/main.swift`, `Mac/ChromeNativeHost.swift`
and `Scripts/install-chrome-bridge.py`. Rebuild and reinstall the Mac app, then
rerun the bridge installer to register the new origin.
The current ID was calculated using Chromium's documented path-ID routine and
Python's standard hash library, only for public extension identity metadata.
No vault cryptography uses that code or library.

## Security and limitations

- Manifest V3 with activeTab, scripting, nativeMessaging and contextMenus.
  HTTPS host access is optional and granted in Chrome's own permission prompt.
  That grant registers an isolated-world content script; revoking it unregisters
  the script and cancels active pickers. No external messaging, remote scripts,
  analytics, disk-backed local/sync storage or clipboard use.
- Chrome launches the small signed `Contents/Helpers/VaultChromeBridge` executable
  via standard input/output. It is outside App Sandbox so Security can verify
  Chrome's running signature; it has no vault or Keychain entitlements. It checks the exact extension origin and its parent's Chrome
  code signature before connecting. Chrome's host manifest permits only that
  extension. This process is a relay: it never creates an SDK session, accesses
  Keychain or owns vault keys. The Mac app alone owns the official SDK session.
- The relay and Mac app communicate through one authenticated AF_UNIX socket.
  Both endpoints verify the same UID, the kernel-provided peer audit token and
  the expected signing identity/team. The app checks the exact embedded helper
  code hash; the helper checks the exact containing app code hash.
  Its private directory/socket permissions are 0700/0600. The filesystem socket
  names a kernel-memory transport; it is not a plaintext vault file. Only scoped
  requests, matching labels and selected fill values cross it; vault keys and
  OTP seeds remain in the Mac app. A mismatched app version fails closed.
- Passive suggestion/status/automatic-login/automatic-code requests never trigger Touch ID.
  For password and code fills, Unlock or toolbar filling can request authentication. The browser
  uses the Mac app's lock policy; closing a picker does not lock the shared vault.
  Global lock ends the list stream and clears account rows from the picker.
- The content script observes field structure. Account names/usernames are shown
  only inside a cross-origin extension iframe, never in page text/attributes or
  window messages. A single-use capability binds that iframe to the tab and
  original top-level document. Only offered item IDs can be selected for the exact
  original request and URL. Closing the picker cancels that request, without
  locking the Mac app. A lock notification clears the inline entries immediately.
  A locked visible picker checks only unlock status every two seconds; unlocked
  lists use the native stream instead of polling.
- Keys and OTP seeds never cross the pipe. Matching account labels enter extension
  memory after unlock; only the selected credential is injected into the selected
  website's form. A website necessarily can read credentials filled into its own
  fields. No notes, full vault list or encrypted cache are sent to the extension.
- The full requested URL stays in memory to honor Exact matching. Nothing logs
  requests/responses or writes decrypted data. The native process suppresses
  stdout/stderr diagnostics and exits after filling or cancellation.
- The worker binds responses to request ID, tab, URL and Chrome document ID.
  Cross-origin form actions, HTTP, hidden/read-only inputs, ambiguous passwords,
  expired codes, and embedded login frames fail closed. Login and verification-code
  submissions use a one-time permission bound to the document. Vault records
  the fields, form, submit button, action, method and target, including button
  overrides. It checks them again before submitting. A new-window target such as
  `_blank` is allowed if unchanged. A change of target stops automatic submission.
  Only same-origin HTTPS actions or exact inert React form-action sentinels
  qualify. The latter dispatch a framework event without a network GET.
- Vault checks submit events for unsafe destinations and effective GET requests
  even if the site copies a filled password, code or card value into a new form.
  The guard cancels unsafe navigation and leaves the fields available to site
  handlers. It uses fixed-size filters for each document to recognize copied
  values without keeping a plaintext history. A false match can block an
  unrelated unsafe submission. The separate one-shot login permission holds
  exact values until consumed or until its two-second timer expires.
  Direct calls to `form.submit()` do not dispatch a submit event.
- Recent account IDs/origins live in Chrome memory-only session storage for five
  minutes, surviving worker suspension without writing credentials to disk.
  A separate one-shot password continuation stores only the same ID/origin/time,
  and is created only after an actual username-only fill. It cannot be inferred
  from the generic recent-account hint.
  This storage stays restricted to trusted extension contexts. Tab closure clears
  the reference; extension reload/browser restart clears session storage. Login
  names, passwords, codes and OTP seeds are never stored there. Matching is rechecked
  after unlock. Automatic attempts also retain only the tab/document reference
  to prevent a worker restart from repeating a cancelled prompt.
- The one username in session storage is what the user typed and submitted on the
  first step of a login, for its tab and exact origin, for at most five minutes.
  The step-2 password list shows only that username's logins, with **Show all**
  for the others. The `alarms` permission clears it when the worker is suspended.
  See [note 70](../security-review/70-step1-username.md).
- Laravel AuthKit's transparent interactive OTP input is supported only when it
  covers the expected decorative slots and is the actual pointer hit target.
  Hidden and noninteractive code fields remain blocked. Automatic-fill feedback
  appears beside the code control; normal states do not set a toolbar error badge.
- Embedded login iframe filling remains unsupported. Chrome separately supports
  card fields in payment provider iframes, limited to the HTTPS origin shown in
  the picker. See [0.27.0](#0270-card-fields-in-payment-provider-frames).
- Chrome excludes generated passwords, reprompt-protected items and
  organizations. Some forms with unusual field markup will need follow-up.
  Errors appear beside the focused field, with toolbar feedback as a fallback
  when inline suggestions are disabled.

## Verification

For 0.17.0, **62 JavaScript tests and 18 native tests passed**. The signed sandbox
bridge tests also passed. These checks cover field recognition, document and
iframe binding, cancellation, shared-session loading/locking, exact OTP account
association, protocol bounds and peer authentication. Public-fixture flow tests
cover username submission, password continuation and submission, then OTP fill
across document and SPA navigation, including asynchronous session writes before
navigation and rejection of cross-origin continuation. The actual Laravel form
structure was inspected without reading or submitting account values.

Run `node --test Tests/Chrome/*.test.mjs` from the project root for browser logic.
Use only public fixtures; never dump native payloads or capture real credentials.
Real user Touch ID, browser password/OTP filling and lock propagation remain the
final acceptance checks. Passing the bridge tests is not proof of that live flow.

## API findings

- [Native messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging):
  Chrome launches the host with the extension origin and uses length-prefixed JSON.
- [Scripting](https://developer.chrome.com/docs/extensions/reference/api/scripting):
  activeTab permits user-invoked isolated-world injection; documentIds binds delivery.
- [Chromium extension IDs](https://chromium.googlesource.com/chromium/src/+/main/components/crx_file/id_util.cc):
  unpacked extension IDs derive from their absolute paths.
- [Web Authentication Proxy](https://developer.chrome.com/docs/extensions/reference/api/webAuthenticationProxy):
  documented for remote desktop software; attachment suspends ordinary WebAuthn
  handling. This is not treated as a general password-manager provider API.
  Vault uses a MAIN-world WebAuthn bridge, with isolated extension transport,
  exact-document checks and official-SDK origin/RP validation.

Extension 0.16.3 fixes SPA route handoff: sender URLs can retain the initial
document address. Requests now use the current tab URL and revalidate that URL
inside the original document, with the same-origin boundary preserved.

0.16.4: selected-account OTP takes precedence over opening choices, including
passive picker loads. Rows use 14px text, a white focus border, and PNG website
icons streamed by Vault from its existing Vaultwarden icon source. No browser
requests to third-party icon hosts are needed.

## 0.17.0 browser operations

With the existing HTTPS permission enabled, explicit WebAuthn create/get requests
open Vault's native confirmation. All key generation, client-data construction,
hashing and signatures go through the official SDK. Vault confirms the encrypted
server save and cache update before returning a new passkey to the website.
The browser receives only the standard WebAuthn response, never the private key.
Conditional requests keep running in Chrome while Vault offers a passkey
without taking keyboard focus. PRF and large-blob requests remain with Chrome. Choose
“Use another provider” in Vault to return to Chrome. A missing content bridge
falls back after 1.5 seconds; cancellation/navigation discards a pending response.

On same-origin HTTPS POST or a supported React form action, Vault checks the
submitted form's associated inputs, including those linked by the `form` attribute.
It looks for one visible username and a matching password candidate, preferring
confirmed new-password fields on change forms.
It suppresses already-saved values or asks to save/update in the native app.
Candidates stay in transient messages/native memory and never extension storage.
Saving requires a click, checks the fresh server revision, preserves other fields,
and verifies the encrypted result before reporting success. Ambiguous fields,
cross-origin/GET submits and forms without a username are not captured.

The SDK public-fixture test creates and signs a web passkey, checks client-data
origin/challenge/type, and verifies that locked authorization is rejected. Browser
tests cover buffers, abort/fallback, original-document binding, native EOF, save
capture bounds and navigation. These do not prove real website acceptance.

Mac 0.17.1 embeds a signed native Safari provider for passwords, OTP and passkeys.
Enable Vault in macOS AutoFill & Passwords settings. macOS does not expose ASSavePasswordRequest;
these save prompts are a Chrome feature.

## Connection recovery

Version 0.24.3 replaces the native host registration with VaultChromeBridge.
After installing build 103 or later, run `Scripts/install-chrome-bridge.py`, reload
Vault in `chrome://extensions`, then refresh existing login tabs. Chrome itself
does not need to restart.

Inline transport failures retain Chrome's exact error text and retry read-only
metadata with backoff (0.5, 1.5, 4, 10, then 30 seconds). Unlock always starts a
fresh port and revokes old choices. A worker disconnect recreates the protected
picker with bounded backoff. Navigation, lost focus and cancellation revoke the
request. Fill selections, saves, passkey operations and biometric prompts are
never replayed after an ambiguous disconnect. Choose the action again if needed.
The helper exits on either pipe closing and has a 130-second hard deadline.
A replaced app still fails closed if its running code differs from the installed
bundle; the installer quits the exact old main process and launches the replacement.


### 0.24.5 update and lock/unlock acceptance

Reload Vault once in chrome://extensions after updating the unpacked extension.
Activate the updated content in a fresh public test document. This initial update
step is separate from normal use: a pending passkey request must recognize shared
unlock in that same document without a page refresh. Vault can show its
unlock panel for conditional passkey requests. Starting an inline unlock
or selecting a login dismisses the conditional panel.

With one match, Vault selects the identity and asks for Touch ID. With
several matches or without Touch ID, choose an identity in Vault.
A fresh unlock in this sign-in panel can confirm a single match.
An unrelated unlock cannot confirm it.
When verification is required, Vault checks Touch ID or the master password
unless this request already has fresh proof. Other requests report whether
the user authenticated for this ceremony. Use another provider returns the
request to Chrome. See [the passkey review](../security-review/62-mac-host-and-passkey-flow.md).

### 0.26.0 review fixes

Reload Vault once in chrome://extensions after updating. The inline picker
accepts a click only after Chrome has shown it fully visible and unchanged for
half a second; a covered or changing picker answers "Vault was covered or just
changed. Look, then click again." Card suggestions open only on your own press
or Tab into the card field, not on a script focus. Requests that wake the
extension's worker are no longer dropped. A sign-in button inside a form
can start a passkey request. The page click cannot sign it. Passive offers
back off if a page repeats them. Stuck page requests time out
after 15 seconds, and the options page lists recent errors (memory only, no field
values) with Copy and Clear. Vault cancels submit events that would send a filled
secret by GET when the form omits its method. See ../security-review/58-picker-hardening.md and
../security-review/61-extension-reliability.md.


### 0.27.0 card fields in payment provider frames

Reload Vault once in chrome://extensions after updating, then reload the checkout.
Many checkouts draw the card number, expiry and security code in the payment
provider's own frames (Stripe, Braintree, Adyen and the like). Press one of those
fields, or Tab into it, and Vault's card picker opens under it. Each row names the
receiving host and any nondefault port. Only the displayed HTTPS origin
gets card data. Fields such as the cardholder name on a different merchant
origin stay empty. A provider's script focus cannot open the picker.
Safari inline card filling is disabled on every platform.
See [the frame review](../security-review/64-card-fill-in-provider-frames.md).
