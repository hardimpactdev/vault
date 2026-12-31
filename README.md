## Security changes for public release

- **Passkeys.** In Chrome, Vault selects a single match and asks for Touch ID.
  Without Touch ID or with several matches, choose an identity in Vault.
  Unlocking in that sign-in panel can confirm a single match. When a site
  requires verification, Vault asks for biometrics or the master password
  unless you just authenticated for that request. An earlier desktop unlock
  never sets the verified flag.
  Mac AutoFill always asks for interaction.
- **Cards.** Chrome shows the receiving host and any nondefault port on each
  card row. Only that HTTPS origin receives data. On a hosted payment form,
  enter any fields on the merchant's separate origin yourself. Safari inline
  card suggestions and fills are disabled on Mac, iPhone and iPad because
  Safari cannot reliably tell whether another element covers the picker.
- **Connected apps.** On Mac, turn on **Settings → Connected apps → Conn**
  to allow Conn requests. Conn starts off. Vault
  preserves an existing opt-in. Release accepts only production Conn signed
  by the expected team. While Vault is unlocked, Conn receives the username,
  password, code or database password it requests without another prompt,
  after Vault checks the exact site and entry. Each passkey ceremony requires
  fresh authentication.
  Use **Add app** to pair another signed Mac app or native server for this
  account. You have 60 seconds to start pairing. Check the verified signer
  and confirm with Touch ID or your master password. Paired clients can ask
  you to pick one item and approve a share. They cannot browse the vault.

See the [security review](security-review/REMEDIATION.md) for the controls and tests.

## Build history

Build **139** shows each site's icon in Conn's login picker, the same one Chrome shows,
instead of a generic key. Vault sends a small PNG (at most 40 px and 6,000 bytes) with each
matching login in the list reply, only for logins that match the exact HTTPS site. A login
without an icon is listed as before. See [security note 66](security-review/66-conn-login-icons.md).

Build **138** puts the passkey panel for Conn's browser at the top right of the browser
content, over the page, instead of at the top centre of the screen. Conn sends where its
page area is (`anchor`, AppKit screen points); Vault places the panel 12 pt in from the
top and right edges, inside the visible screen, above the Conn window. Without a usable
anchor the panel opens where it did before. The anchor is placement only.

Build **137** keeps your place across a lock on the Mac, iPad and iPhone. After you
unlock, Vault shows the section, vault filter, search and entry that were open. The
iPhone locks each time you leave the app, so a copy and paste into another app no
longer sends you back to the list. Sign-out, another account and a closed Mac window
still start at All items. The place lives in memory only; quitting the app drops it.

Build **134** stops the Touch ID fingerprint flickering about once a second on the
Mac passkey panel, SSH panel and lock screen. macOS reported Apple's control as
covered whenever its window had been still for about a second; a near-invisible
layer under the control now keeps the window animating. Chrome stays **0.26.0**
and Safari **0.20.0**.

Build **133**, Chrome **0.26.0** and Safari **0.20.0** fix the 2026-11-10 review.
The inline picker accepts a click only after it has
been on screen, unchanged, for half a second, and card suggestions open only when
you press or Tab into the card field yourself. On the Mac the list, Trash and
Password health headers show the active vault filter. The iPhone can create
Database entries. Offline edits survive a
master password change on another device, and the Chrome extension answers the
first request after its worker sleeps. See security review notes
[58](security-review/58-picker-hardening.md) to
[62](security-review/62-mac-host-and-passkey-flow.md).

Build **132** introduced payment card filling. Chrome requires an explicit pick
and never submits the payment form. See the [original card review](security-review/57-card-fill.md)
and [current origin rules](security-review/64-card-fill-in-provider-frames.md).

The shared authentication watermark now fills its viewport through all four
corners and carries moving sections on every visible outline. Geometry is cached
on size changes, preserving 10 pt offsets, logo corners and existing motion/glass.
See [the coverage review](security-review/48-watermark-viewport-coverage.md).

Desktop unlock now embeds authentication in the existing main lock window and
shares the native glass controls with browser/SSH approval. Chrome **0.24.6** lets
a trusted inline login Unlock continue an already pending explicit passkey get
in that document; passive discovery stays passive. The shared contour watermark
now visibly animates and pauses when hidden or Reduce Motion is enabled. See
[the lifecycle and security note](security-review/47-desktop-unlock-and-inline-passkey.md).

Browser unlock and Chrome **0.24.5** now share the combined native authentication
panel. Pending passkey lookups survive a locked-to-unlocked transition in the same
page. The native panel handles credential selection and confirmation. See
[the continuation review](security-review/46-browser-unlock-passkey-continuation.md).
Initial extension update/reload is separate from normal lock/unlock recovery,
which requires no page refresh. Physical Touch ID and site acceptance remain
separate from the public-fixture tests.

# Vault

[Vault Studio](Studio/README.md) is the app-specific screen catalog and design
workspace. It uses the shipping views with public demo states. Build and run it
in the build VM with `python3 Scripts/studio.py --watch`.

SSH entry details now offer **Show private key** and **Copy private key**, including
keys saved before this update. Generated keys have the same controls before Save.
Keys stay hidden until requested; copies use the existing device-only 60-second
clipboard policy. Lock, backgrounding and leaving the field clear the reveal.
See [the access checks and validation limits](security-review/54-ssh-private-key-export.md).

Mac build **103** and Chrome **0.24.3** use a dedicated signed native-messaging
transport. Inline connections recover with backoff; Unlock creates a fresh port,
and errors retain Chrome's reason. Re-run `Scripts/install-chrome-bridge.py`, reload
Vault in `chrome://extensions`, and refresh login tabs after updating. See the
[connection recovery review](security-review/42-chrome-connection-recovery.md).

Build 95 shows the passkey popup during unlock, lookup and signing. Vault errors retain the
identity choices and Use another provider; that link is also available while locked.
A website checks the credential after handoff, with no server-acceptance callback
to Vault. See [the attempt review](security-review/40-visible-passkey-attempt.md).

Build 94 and Chrome extension 0.24.2 fix a reproduced GitHub compatibility error
when its library replaces credential.toJSON. Reload Vault in chrome://extensions and refresh the GitHub page. See
[the handoff review](security-review/39-github-passkey-handoff.md).

Mac build 93 makes Vault's credential-provider panel fit its content and reuses an
unlocked desktop session for passkey lookup. A locked or unavailable
desktop session still uses the native provider's normal unlock flow. The desktop
also imports a provider's confirmed encrypted cache before listing passkeys.
GitHub's reported authentication rejection remains unconfirmed by live acceptance;
see [the follow-up review](security-review/38-native-passkey-session.md).

Build 92 fixes passkey destinations. Registration shows matching logins first and
preselects one using the password AutoFill domain rules. **Add passkey** appends;
it never replaces or merges existing keys. **Save as new login** remains explicit.
The passkey picker identifies credentials by their own username and entry name.
See [the passkey review](security-review/37-passkey-existing-entry.md) for tests,
limits and a safe Trash/restore repair path.

Personal Vaultwarden client for iPhone, iPad, and Apple Silicon Mac. Native SwiftUI
apps share the official Bitwarden SDK core. iPhone and iPad include a native
AuthenticationServices AutoFill extension; Chrome uses the local Mac bridge.

## Current state

Unconfirmed saves now lock immediately and require online unlock before cached
secrets become available. Failed browser unlocks keep the password window open
for retry. Database edits preserve linked/custom-field metadata; SSH edits include
favorite, folder, tags and custom fields. See
[the review disposition](security-review/41-session-recovery-and-edit-preservation.md)
for verified findings, regression coverage and acceptance limits.

**Passkeys in existing logins:** a website's Create passkey flow can save into an
existing personal login or a new one. Vault preselects a matching website login;
**Choose another login** opens searchable destinations. **Add passkey** appends
without replacing existing keys. Passwords,
OTP seeds, notes, attachments, history, custom fields, favorite/folder metadata and
unknown encrypted fields remain unchanged. Apple providers and the desktop browser
bridge use the same revision-checked save path. Website exclusion rules still
apply; replacing a key in Vault does not revoke it on the website. Organization,
master-password-reprompt and legacy unkeyed targets are excluded.

**Automatic sync** starts after opening/unlocking the app. Authenticated
Vaultwarden WebSocket notifications trigger an encrypted HTTPS refresh after a
short debounce. Reconnecting refreshes once to cover missed events. Settings shows
**Automatic sync: Live** when connected, **Periodic** when falling back, or
**Paused** while locked. Account-revision checks still run every 30 seconds, with
a full refresh every five minutes; failed checks back off to five minutes.
iPhone/iPad stop both the listener and checks outside the foreground. Mac keeps
them while its session is unlocked. There is no background iOS push/wake service.
Pull-to-refresh and Mac ⌘R still request a full sync. Cached entries remain usable
during a refresh or network failure; tap the sync-status message to retry or renew
an expired sign-in. Neither payloads nor access tokens are logged or persisted;
credentials are sent only in an HTTPS/WSS Authorization header, with redirects
refused. Notifications only invalidate the cache; the SDK still decrypts every
entry through the existing guarded sync path.

Edits retain their original revision across automatic refreshes. A changed entry
keeps the in-memory draft, disables Save and offers **Reload latest version** with
confirmation before discarding edits. A pre-save conflict also starts a refresh.
Remote key/account changes lock the session; uncertain writes still require online
recovery. Sync commits compare the shared encrypted cache under the write lock so
an older response cannot overwrite a newer provider save.

**Custom fields, Favorites and folders** use the same native editor on all three
platforms. Entry Edit includes text, hidden and checkbox fields with rename,
reorder and delete actions. Other personal entry types expose **Fields and folders**
in their actions. Tap a custom value in details to copy it locally for 60 seconds;
hidden values stay masked until revealed. Existing linked fields are preserved,
reorderable and removable, but their links must be edited in Bitwarden.

Favorite and Folder controls sit above the custom fields. Filter through **All
vaults**, or use **Favorites** in the Mac/iPad sidebar. **Manage folders** creates or
renames folders; selecting **No folder** removes an entry from a folder. Folder
names are encrypted by the SDK and cleared from memory on lock. Folder deletion has an entry preview; see Delete a folder below. Database schema fields remain controlled by the Database editor.

**Secure notes, cards and identities** can now be created and edited. The iPad/Mac
category plus button creates that type; All items and the iPhone plus menu offer
Login, Secure note, Card and Identity. Card numbers/security codes and identity
document numbers are masked by default. Labels stay visible when fields are filled.
Drafts live in memory and dismiss on lock or lost access. Shared logins and notes support online editing when collection permissions allow it. Older personal logins can be edited directly when Vault can safely
upgrade all of their fields. Older entries with attachments, passkeys, or
unsupported data still need an update in the Bitwarden web vault first. For keyed
entries, existing attachments, custom fields, favorite/folder metadata and unknown
encrypted fields are preserved. SDK encryption, fresh revision/access
checks and verified encrypted-cache persistence guard writes; an uncertain save
locks Vault and requires online reconciliation before another write.

The iPad uses the Mac-style credential sidebar with matching 16-point side/bottom
control spacing, a searchable icon list and contextual entry actions. Authentication
stays centered, with readable light/dark buttons. The user confirmed Safari's
Laravel Cloud username/password/OTP flow on the physical iPad. Some device acceptance is still open.

**Chrome unlocks desktop Vault.** After you complete Touch ID or enter the
master password, dismissing the picker leaves Vault unlocked. Your usual
idle timeout, sleep, screen lock and manual lock still apply. Closing a
request before authentication finishes cancels that attempt.

Before installation, run `python3 -B Scripts/check-live-peers.py` on the Mac
that will run Vault. It checks Apple SSH, Chrome and Conn against the Release
signing requirements. Missing apps and development builds fail the check.
The audit does not install software or grant access.

**Conn browser logins** use the signed local bridge. On an HTTPS sign-in
page, open Conn's key menu and choose a matching Vault login. After opt-in,
Conn can list matching names, usernames and optional icons. While Vault is
unlocked, a request to fill a specific field needs no further prompt. Vault
checks the exact site, entry, permissions and session again before returning
that field. Personal logins stay in Vault.

The existing `Vault --conn-bridge` command keeps its framed JSON for
`database`, `login` and `passkey`. `--app-bridge` is an alias. Vault checks
the signed relay and its parent. Chrome's helper cannot make app requests.
Conn cannot send browser fills. Safari and the macOS passkey provider use
separate sockets.

Connected apps use native XPC while Vault is running. Opening the pairing
window or enabling a connected app registers a sandboxed per-user LaunchAgent for discovery
at `group.com.nckrtl.vault.connected-apps`. If macOS needs approval, allow
Vault in **System Settings → General → Login Items** and reopen Vault.
The desktop app handles each request directly. When pairing is closed
and all clients are disabled, Vault retires the endpoint. Only built-in
Conn also supports the relay. See [Connected apps](CONNECTED_APPS.md) for
the XPC contract, prompt limits, optional server links and revocation.

**Duplicate** is available in an entry's actions. It opens a draft, copies the
password and every other field, and opens the separate new entry after Save.
Personal logins use the full login editor; other entry types let you change the
name and notes while preserving their remaining fields. Folder, favorite,
reprompt, URI matching, custom fields, password history and passkeys are retained.
Passkeys and SSH keys remain the same credentials, not new registrations or keys.
Shared copies stay in the same organization and collections and require permission
to edit and view secrets. Shared logins and notes also support online editing.

Attachments receive separate server IDs and uploads, verified by downloading the
encrypted bytes. Limits are 10 MB per file, 50 MB total and 50 files; unsupported
attachments block the whole operation before creation. Legacy unkeyed entries can
be copied unchanged; update them in Bitwarden before editing the copy in Vault.
Interrupted or unverified writes require online recovery and checking the new
entry before retrying. Duplication preserves encrypted fields and the wrapped
item key; all field encryption uses the official SDK. Drafts remain in memory.

**Password history** is available in entry details when previous passwords exist.
Expand it to reveal or copy a dated value. Protected entries still require the
master password. History stays in native memory and uses the SDK for decryption.

Use the entry's **Move to Trash** action to delete a personal item recoverably.
Find **Trash** in the Mac sidebar or iPhone/iPad Settings → Vault; search and tap
**Restore** to bring an entry back. Deleted entries stop appearing in AutoFill and
the SSH agent. Organization entries remain read-only, and Vault exposes no
permanent-delete action. Your Vaultwarden retention setting controls expiry.

**Password health** checks weak and reused passwords locally when opened. Find it
in the Mac sidebar or iPhone/iPad Settings → Security. It uses the official SDK's
strength scoring and exact password-byte comparisons. Results stay in memory and
clear on lock or item changes. Protected, inaccessible and empty passwords are
excluded. This is not a breach check. Open a finding to view the entry and visit
its website; change the password there before updating it in Vault.

Mac 0.25.0 also ships Safari generation/save/update from the iOS 0.18.0 slice.
Successful generation and saving now count as desktop activity. Mac Safari is enabled for `id.laravel.com`. Its inline Unlock Vault picker was
observed; complete Touch ID/fill/save/passkey acceptance remains pending.

Native Safari AutoFill reuses a recently selected login for subsequent password
and code requests on the same HTTPS origin after unlock. Safari controls when
those requests occur; the native provider cannot submit forms or inject a future
OTP without a request. The Apple index contains only OTP identities with generic
labels, opaque IDs, and saved hosts, never account names or secrets. Passwords
remain available through Apple's Passwords picker.

The optional Safari web extension adds an inline picker and page-aware password/OTP
continuation on iPhone, iPad and Mac. Enable **Vault** in Safari's Extensions settings
and allow it on the login website (Laravel Cloud uses `id.laravel.com`). On iOS this
is **Settings → Apps → Safari → Extensions → Vault**; on Mac it is **Safari → Settings
→ Extensions**. Focus the email/password field, unlock if needed, and select an
account. The Safari and Chrome web extensions can submit login and verification-code
forms after filling when the submit action is safe and unambiguous. Both record
the target, including any submit button override. A new-window target such as
`_blank` is allowed. A change of target stops automatic submission.

The Safari web extension shares Chrome’s login and code detection and isolated picker.
Safari lacks occlusion tracking, so the extension and the native broker reject card requests. A Safari-specific background script checks
the active top-level HTTPS tab and a document nonce before every fill. Account hints
stay in native memory and are bound to Safari profile, tab and exact origin. New
pages on another origin require another selection. Neither the background script
nor the picker receives vault keys or OTP seeds; only the selected fields reach the
form. Safari permissions remain controlled by the user, and private browsing is not
implicitly enabled. Embedded login frames are not supported in this first version.

On a login with separate username and password steps, the password picker in Chrome and
Safari shows the logins for the username you picked or submitted on the first step.
**Show all** lists the website's other logins. See
[the step-1 username note](security-review/70-step1-username.md). If Vault is unlocked, exactly one
login of that website has the username and the page shows that account, Vault fills and submits the
password step once. See [the automatic password note](security-review/71-step2-automatic-password.md).

Mac Safari shares the existing desktop/Chrome SDK session through a separate,
App Group Unix socket. Both endpoints authenticate the peer's audit token and exact
installed code signature. iOS uses an SDK session in the native extension's memory,
with a five-minute lifetime after a confirmed fill. An unused unlock expires after
one minute and cancellation revokes it. A main-app lock/sign-out revokes the iOS
Safari session; native process termination loses it and requires another unlock.
Biometrics must be enabled in Vault for browser-initiated unlock. The existing native
AutoFill provider still handles other apps and Safari passkeys; the web extension
does not intercept passkeys.

Safari 0.18.0 adds **Generate password** to supported new-password fields. One tap
unlocks if needed and fills the new and confirmation fields through the official
SDK generator. It does not submit registration or password-change forms. After
submitting a supported same-site HTTPS form, a protected extension panel offers
**Save login** or **Update** for the matching account. **Save password…** in the
field picker is also available. Confirm only after the website accepts the change.
Updates reuse the existing save path, preserving OTP, passkeys, notes and attachments.
Organization and master-password-reprompt items remain outside browser editing.

Pending save values stay in native memory for at most two minutes; browser state
holds only opaque proposal handles. A trusted submit can finish staging from its
recently verified document during same-origin navigation. This exception accepts
form values only: review, unlock, generation and saving still require the current
active document and protected, visible extension frame. Proposals do not continue
across origins, and lock, account change or process termination revokes them.
No keystroke capture or automatic server write is performed. Forms implemented
without a submit event can use the explicit Save password action.

Safari's source is in `SafariExtension/`; `Scripts/build-safari-resources.py` packages
shared files from `ChromeExtension/` before Xcode builds. Edit those shared sources,
not the generated `SafariExtension/Resources` copies. Both extension targets and
entitlements are defined in `project.yml`. The user confirmed Safari 0.17.3 on a physical iPhone:
Face ID, full-sized account picker, username selection, password continuation and
automatic matching OTP all work. New 0.18.0 generation/save acceptance remains a
separate physical-device check; fixture success does not establish that result.

Both platforms support organizations, collection browsing, and Database items.
Shared login and note editing is online only; other shared types remain read-only.
Sync an existing confirmed membership, then use the vault filter to choose
an organization or collection.
Database uses a versioned secure-note convention with encrypted custom fields:
internal `type: "database"`, displayed **Database**. See [the schema](DATABASE.md).

**Open in database client** sends non-secret connection metadata in the URL.
Any app registered for that scheme can see the entry name, driver, host, port,
database name, TLS parameters and database username. For an SSH tunnel, it also
sees the SSH host, port and username. The URL never contains passwords. Vault
copies the database password only to the local clipboard for 60 seconds. On
Mac, Vault marks it concealed and clears it if unchanged. A crash or forced
quit can interrupt that timer. On iPhone and iPad, the system enforces expiry.

Conn lists Database entries and fetches their credentials through `Vault --conn-bridge`.
See [DATABASE.md](DATABASE.md#conn).
Conn's browser also signs in with and creates passkeys through the same relay (`kind: "passkey"`). Vault is the authenticator and shows its own panel; every sign-in and creation needs Touch ID or the master password. See [security note 65](security-review/65-conn-bridge-passkeys.md). A page's conditional sign-in shows the panel only when an unlocked Vault has a match, and leaves the keyboard in Conn; see [Connected apps](CONNECTED_APPS.md#conditional-passkey-sign-in-conn). Demo captures: `VAULT_UI_DEMO=1 VAULT_UI_SCREEN=conn-passkey-<choose|one|verify|verify-password|locked|none|error|create|create-verify|create-verify-password> VAULT_PASSKEY_SNAPSHOTS=1`, or `python3 Scripts/mac-browser-snapshots.py --surface conn-passkey <Vault.app> <new-dir>`.

The Mac uses one desktop/Chrome unlock session with authenticated local
IPC. Settings offers app-switch, 5-minute, 15-minute (default), 1-hour, or explicit
locking. Sleep, screen lock, closing Vault, and quitting always lock. The inline
Chrome picker shows compact entry rows and dismisses on outside focus. Selecting
a username, or submitting one yourself, carries that account through a one-shot password step
and OTP filling.
Chrome can submit both login and verification-code forms after filling when the
submit action is safe and unambiguous. Passive
suggestions never prompt for Touch ID; explicit unlock shows the biometric prompt
without a backing window. See [Chrome setup and boundaries](ChromeExtension/README.md).
Chrome includes explicit passkey creation/sign-in and
password save/update confirmation. Safari on Mac now includes a signed native provider for passwords, verification
codes and passkeys. Enable Vault in macOS AutoFill & Passwords settings.
Xcode GUI builds provisioned both required profiles despite xcodebuild reporting
No Accounts. Live browser acceptance of Safari and the new Chrome operations
remains separate from build/test verification.

0.13.0 / 36 adds iPad support with a two-column layout at regular widths and a
native Mac app with search, login creation/editing, OTP copy, attachment previews,
and automatic biometric unlock. Each device signs in separately and syncs the same
server vault. Biometric keys remain local to that device. Shared login/note editing is now supported online; shared attachment and passkey writes are not.
QR scanning on Mac and Intel Mac support are not included. Existing passkeys remain encrypted and preserved during edits.

The Mac package combines the official iOS binaries with a build of the
matching official Rust SDK for macOS arm64, with a small web-client-data binding
patch that delegates JSON generation and hashing to the existing SDK. See
[SDK provenance and rebuild instructions](Vendor/BitwardenSdk/README.md).

0.12.0 adds iOS password save/update requests with explicit confirmation, fresh
server checks, and preservation of other item fields. Safari delivery and live
saves still need phone acceptance.
0.11.0 added explicit personal passkey creation from Safari, separate editable
website rows, and tap-to-copy passwords (device-only, expires after 60 seconds).
Existing personal passkey assertions are also implemented. Login editing, SDK password
generation, OTP entry, and on-device QR scanning are also implemented. Earlier
slices added search, Liquid Glass controls, automatic Face ID, app/website icons,
full-width rows with native scroll-edge blur, and read-only attachment previews. Native SwiftUI replaced the
original Tauri plan. Login/sync, personal vault reading, Face ID, Safari password
filling, OTP details/setup, and OTP suggestions are implemented. The user confirmed
login, Face ID, password filling, OTP filling, and acceptable AutoFill speed on a physical iPhone.
The extra local domain lookup is removed; Apple's limited OTP index remains.
The temporary timing UI is removed. Settings reads the actual bundle version.

Automated checks cover official SDK crypto, encrypted cache migration, offline
session unlock, wrong-password recovery, interrupted unlock, background privacy
state, URI matching, and Keychain access. Apple's suggestion-store integration
check remains excluded on the simulator; it is not evidence of live sign-out cleanup.

Remaining slice-6 phone acceptance: offline Safari filling; cancelled Face ID and
password fallback; background/reopen while viewing details or unlocking; and
sign-out removal of Keychain/cache/suggestions. Do not sign out a real account
as an automated test.

Passkey assertion and creation need live Safari acceptance. Attachments now have
a limited read-only viewer; phone download/preview acceptance is still needed.

## Build and test

Build, run and test Vault in a disposable macOS build VM or machine. Install only
tested artifacts on your own Mac and devices. Scripts that refuse the build VM
compare the host name with `VAULT_BUILD_VM` (default `build-vm`).

Requires Xcode 27 (iOS 26.2 SDK minimum), XcodeGen, Rust, Node and Python 3.
Keep DesignKit next to Vault:

```sh
git clone https://github.com/hardimpactdev/design-kit ../design-kit # or pull it
Scripts/fetch-bitwarden-sdk.sh   # or: bash Scripts/build-bitwarden-sdk.sh
xcodegen generate
export VAULT_PHONE_SIMULATOR="$(xcrun simctl create vault-my-task-phone 'iPhone 18 Pro')"
export VAULT_IPAD_SIMULATOR="$(xcrun simctl create vault-my-task-ipad 'iPad Pro 13-inch (M5)')"
Scripts/test-vm.sh
```

`Scripts/chrome-overlay-proof.mjs` and `Scripts/chrome-extension-reliability-proof.mjs`
drive real Chrome in the build VM against the Debug build with public fixtures
(`Tests/Chrome/Fixtures/`): page-overlay attacks on the picker, and the cold worker
and passkey gesture paths. See notes 58 and 61 for how to run them.

`Packages/VaultCore` holds the non-UI code every app and extension links. Its portable
tests need no app, simulator or signing, only the SDK:

```sh
swift test --package-path Packages/VaultCore
```

`Scripts/test-vm.sh` runs them too. `Shared/` keeps the SwiftUI views and the resource that each
target compiles in. Tests that show app views, read the host app's configuration or check a
platform's own SDK, AutoFill or Chrome path live in `Tests/` and `MacTests/`. Fixtures use
precomputed keys (`fixtureClient`, `unlockFixture`); tests about passwords or the KDF derive for real. The Studio apps build the same VaultCore sources with
`VAULT_STUDIO` as `VaultCoreStudio`.

`project.yml` is the source of truth. Tests use public fixtures. Both
simulator UDIDs must be distinct and belong to an available iPhone and iPad,
respectively. The runner records their names, UDIDs, runtimes and device types
in `simulators.txt` in the evidence directory. Create your own simulators in the
VM and keep the variables set through any captures.
Each standalone run prints its own `.build-vm-evidence/run.XXXXXX/` directory.
When finished, run `xcrun simctl delete "$VAULT_PHONE_SIMULATOR" "$VAULT_IPAD_SIMULATOR"`.
The Apple code-index
round trip remains excluded because its simulator XPC call can hang; physical
AutoFill acceptance is separate.

Check signing with `security find-identity -v -p codesigning`. Mac protected
Keychain tests and device builds need **Apple Development**, not just Developer ID.
Set your own team, bundle identifiers, App Group and Keychain group in `project.yml`
(see Identifiers below). `Scripts/unlock-signing.sh` unlocks
`~/Library/Keychains/signing.keychain-db` in the build VM from
`~/.config/signing/keychain-password`; never use a GUI password prompt or print
the password. New app IDs can require one Xcode GUI **Product → Build**:
`VaultMac → My Mac`, then `Vault → Any iOS Device`. Do not Run against a real vault.
CLI provisioning uses `-allowProvisioningUpdates -allowProvisioningDeviceRegistration`.

### Public UI captures

Debug builds alone include demo mode. It bypasses the real account, Keychain,
browser bridges and SSH agent. Build Debug with the same derived-data paths as
`Scripts/test-vm.sh`, then capture to **new, empty** directories:

```sh
python3 Scripts/ios-ui-snapshots.py <iphone-simulator-UDID> \
  .build-vm-ios/Build/Products/Debug-iphonesimulator/Vault.app .build-captures/iphone
python3 Scripts/ios-ui-snapshots.py <ipad-simulator-UDID> \
  .build-vm-ios/Build/Products/Debug-iphonesimulator/Vault.app .build-captures/ipad
python3 Scripts/mac-ui-snapshots.py \
  .build-vm-mac/Build/Products/Debug/Vault.app .build-captures/mac
```

Set `SIMCTL_CHILD_VAULT_UI_BIOMETRICS=0` for an iOS capture with the demo’s
Face ID switch off. The default fixture has it on; neither reads or changes real biometric settings.

The Mac app streams public PNGs to the runner; it needs no extra sandbox file
access. Simulator captures wait for a Debug-only readiness marker after the requested
page or sheet appears. Review every light/dark image, including
sheets, on all three sizes. A successful command does not establish visual quality.
For scroll-edge comparisons, launch the iPhone demo with `VAULT_UI_SCROLL=300` and wait at
least two seconds before capturing. This Debug-only offset applies only to public demo data.
Simulator captures are app screenshots, not VM snapshots.

For list-search review, run `python3 Scripts/mac-ui-snapshots.py --search <Vault.app> <output-dir>`.
It captures the native toolbar before search, with an empty focused field, with a query,
and after Escape, in light and dark. Mac and iPad replace the title and full toolbar
capsule with search until × or Escape closes it. An empty focused field is still search
mode; deleting its text does not restore the controls while the user is still searching.
The iPhone already replaces its bottom controls with a full-width search field.
Set `SIMCTL_CHILD_VAULT_UI_SEARCH=GitHub` (or an empty string for focus only) with
`ios-ui-snapshots.py` to capture that state on either simulator.

For menu bar review, run `python3 Scripts/mac-ui-snapshots.py --menubar <Vault.app> <output-dir>`.
It captures the flyout with recent SSH requests, without any and locked, and the icon at each
fill, in light and dark (8 total). The demo adds nothing to the real menu bar.
`--ssh-grace` instead captures the approval with its 1 minute note, every follow-up popover and
the flyout with waiting requests (20 total). It runs the production agent on a made-up key with a
clock that stands still; nothing evaluates Touch ID or signs.

For fixed-header review, `python3 Scripts/mac-ui-snapshots.py --headers <Vault.app> <output-dir>`
captures the scrolled Mac list and login, database, card and SSH editors in both appearances
through ScreenCaptureKit. Login also has captures at rest and at the end of the form (14 total). It captures only this process's public fixture windows. iOS editor
captures accept `SIMCTL_CHILD_VAULT_UI_EDITOR_SCROLL=180` with `ios-ui-snapshots.py`.
Login, database, record and SSH entry editors opt into the shared bordered header: on Mac its
hairline exactly matches the footer and replaces the top fade. Both Mac bars are 58 pt, the form
has 20 pt top and side padding, and content scrolls beneath the frosted footer. The existing
bottom scroll-edge behavior is retained. On iOS the navigation bar
uses a stable native background and system separator with the top scroll edge hidden.

### Package a tested build

After tests and visual review, commit the slice and run in the VM:

```sh
Scripts/build-release.sh mac
Scripts/build-release.sh ios
```

Public distribution signing is the default. Before a public Mac build, Vault
verifies the pinned SDK and checks every Mac archive member against the
deployment target in `project.yml`. Vault requires macOS 27.0 or later.
All 757 objects in the pinned Mac archive meet this minimum. Internal builds
skip only the deployment target check and still verify the pin.

Each command reruns the test suites,
archives Release and exports locally using the installed identities and profiles.
The Mac export uses Developer ID (`Vault.zip`). The iOS export uses App Store
Connect (`Vault.ipa`). Both exports stay local by default.

To submit a public Developer ID build for notarization, use one of these
commands. The second reads `ASC_KEY_PATH`, `ASC_KEY_ID` and `ASC_ISSUER`
from the environment. You can also pass `--asc-key-path FILE --asc-key-id ID
--asc-issuer UUID`. Keep the private key outside the checkout.

```sh
Scripts/build-release.sh mac --notarize --notary-profile PROFILE
Scripts/build-release.sh mac --notarize
```

Vault checks the exported ZIP before submission, waits for Apple and saves
`submission.json` and `notarization.json`. On acceptance it staples the app,
validates the ticket, checks Gatekeeper and repacks the app. It verifies
the unpacked final ZIP and writes `Vault.zip.sha256` and `SHA256SUMS`.

Run `Scripts/build-release.sh chrome` with Node.js and Python 3 to test the
Chrome extension and validate its manifest and local dependencies. Upload
`dist/vault-chrome-extension-<version>.zip` to the Chrome Web Store. The
version comes from the manifest. A sibling `.zip.sha256` verifies the ZIP.
The command makes no upload and needs no Apple tools.

For internal device testing only, use `Scripts/build-release.sh --internal-dev mac`
or `Scripts/build-release.sh --internal-dev ios`. Only this mode permits Apple
Development signing. The result is `Vault-internal-dev.zip`.

Both modes unpack the final archive and verify the team and signatures. Each app
and extension must have its expected bundle ID, the exact Vault App Group and
the Keychain and AutoFill entitlements its role requires. All Mac executables
require Hardened Runtime. The Mac app and both extensions must be sandboxed.
The standalone Chrome bridge runs outside the sandbox with no App Group or
Keychain access. Debug markers, debugger entitlements and temporary sandbox
exceptions fail either mode.
Each run writes evidence under `.build-delivery/<commit>/<public|internal-dev>/<platform>/run.*/`.
Check the distribution status in `BUILD.txt` and verify `SHA256SUMS`.

To install an internal build, copy it to the Mac you install from. Check and
extract each internal archive separately:

```sh
shasum -a 256 -c SHA256SUMS
ditto -x -k Vault-internal-dev.zip .
# Mac archive:
<checkout>/Scripts/install-mac.sh "$PWD/Vault.app"
# iOS archive, from the Mac already paired to these devices:
<checkout>/Scripts/install-ios.sh <iphone-device-name-or-UDID> "$PWD/Vault.app"
<checkout>/Scripts/install-ios.sh <ipad-device-name-or-UDID> "$PWD/Vault.app"
```

Install scripts require an existing signed build, refuse the build VM, and do not
build, re-sign, pair devices, or change account data. iOS installation uses
`xcrun devicectl device install app` on the paired Mac. Neither script proves
acceptance; check the installed version, then perform the device checks.

## Identifiers

- App: `com.nckrtl.vault`
- Extension: `com.nckrtl.vault.autofill`
- App Group: `group.com.nckrtl.vault`
- Keychain group: `$(AppIdentifierPrefix)com.nckrtl.vault.shared`

Contributors building their own copy must set their own team ID (`DEVELOPMENT_TEAM`) and bundle prefix (`bundleIdPrefix`, `PRODUCT_BUNDLE_IDENTIFIER`) in `project.yml`.

## Test on your phone

1. Enter your vault server’s HTTPS URL. The server field starts empty.
2. Sign in inside Vault. If prompted for an authenticator code, re-enter your
   master password and the current code. Password fields are cleared on submission.
3. Verify item names, open a login, and check its details.
4. Enable Face ID in Vault Settings; lock, then unlock again.
5. Enable Vault in iOS Settings → General → AutoFill & Passwords.
6. In Safari, visit a matching login website, open the password-provider picker,
   choose Vault, unlock, and select a login. Password identities are not indexed.
   Verification-code suggestions use the limited metadata index described below.

## Security boundaries

All password hashing, key derivation, and vault cryptography use Bitwarden's official
SDK. There is no custom cryptography. SDK key state lives only in memory. A saved
unlock key uses Keychain `WhenPasscodeSetThisDeviceOnly` plus `biometryCurrentSet`;
biometric enrollment changes require master-password unlock and reenrollment.
Refresh tokens use device-only, when-unlocked Keychain storage. Vault binds each
token to its HTTPS server, email, account ID and login generation. Vault saves
the encrypted cache first and migrates legacy tokens after unlocking the old cache.
It never stores the master password. The cache holds the encrypted sync payload,
wrapped account keys, server, email, KDF settings, login generation and timestamp.
Vault writes the cache atomically with complete file protection and excludes it
from backup. Networking uses ephemeral HTTPS sessions, normal certificate
validation, no redirects and no disk cache or cookies.

Decrypted views and SDK clients are discarded on lock. Swift/SDK-managed allocations
are not a guarantee of immediate zeroization of every copied string. No vault data,
raw server errors, or SDK error details are logged by Vault. Background UI is covered.
Password, OTP, and existing-passkey filling normally use the shared encrypted cache.
Both AutoFill extensions decrypt eligible login entries only (or a selected record),
not SSH keys, cards, or notes. Explicit password/OTP saves and passkey creation can
refresh the shared token and contact Vaultwarden. Duplicate detection and passkey
registration still need a full encrypted sync; this is an extension trust boundary,
not a network-free provider. An interrupted server write also requires authenticated
sync before the next unlock can release cached secrets. A shared advisory file lock
serializes cache-mutating network operations across the app and extensions.

**Sign out** clears local credentials, the encrypted cache, saved account details
and suggestions on this device. Sync or discard pending edits first. Sign-out is
local only. A copied refresh token can remain valid. Revoke sessions on the
Vaultwarden server. Account-wide deauthorization affects other devices too.

When Vault receives a server logout or confirms that the refresh token is
invalid, it locks and records the revocation on disk. The app and extensions
block offline unlock, even after restart, until a fresh online sign-in. Vault
removes the local refresh token, biometric key and website rankings. It invalidates
recent password selections and requests removal of Apple's code suggestions.
If the store is unavailable, an App Group marker tells the app to retry on launch,
activation or unlock. If there are unsynced edits, Vault keeps those edits and
the encrypted cache. Network errors alone never trigger revocation.

Swift String copies, including master-password arguments and brief
SDK-to-SSH-agent handoffs, cannot be guaranteed to be wiped from memory.
One user-approved exception to encrypted-only persistence is Apple's code suggestion
index: website domains, opaque item UUIDs, and a generic "Vault code" label only.
No usernames, item names, URL paths/queries, passwords, OTP seeds or generated codes
are provided to that index. Website ranking retains up to 100 requested hostnames
and opaque item IDs in the App Group. This metadata survives ordinary locks and
clears on sign-out or revocation. For password and code continuation, AutoFill
keeps an exact HTTPS origin, opaque item ID, timestamp and epoch in its private
preferences. The hint is eligible for less than five minutes and only for that
origin. Changing the shared epoch invalidates it immediately. An inactive
provider can retain the expired data on disk until it next initializes, becomes
active or reads the hint. Each of those paths removes stale hints.

**Load website icons** is off by default. To opt in, turn it on in **Settings →
Privacy**. Each request sends a website hostname to your configured vault
server. This choice applies to Vault, AutoFill and browser integrations.
Turning it off stops new requests and clears the app's in-memory icon cache.
See [security review remediation](security-review/REMEDIATION.md).

## Spike limitations

- Authenticator (TOTP) 2FA only. Other providers/device-verification challenges need work.
- Shared editing is limited to online logins and secure notes with collection edit/view rights.
  Shared offline edits, attachment/passkey writes and other shared types remain unsupported.
  TOTP setup can update an existing personal login. Older unkeyed items with attachments,
  passkeys or password history must first be updated in Bitwarden; Vault blocks unsafe migration.
- Master-password-reprompt items can be viewed in the app after SDK password verification.
  They remain excluded from AutoFill and OTP suggestions. Approval ends on leaving
  the detail screen, locking, or a successful sync; no hash or password is stored.
- Default/Base domain AutoFill uses the bundled public/private suffix list. Host/Exact
  rules remain restricted; unsupported matching modes fail closed.
- SDK V1 account key state only; no account crypto migration is performed.
- No independent security review or production-readiness claim.

## SDK pin and licensing

Swift package: `bitwarden/sdk-swift@3c96769f1cbd72485f87264d17c8787dd1cf762f`.
Official binary: `4.0.0-8652-7d5b101`, SHA-256
`fc89ab9f4734abebeb2cadf32f5277042ca6aab5268282f82c58166a7177cf90`.
Corresponding source: `bitwarden/sdk-internal@7d5b1010297d6f2352b55c3d2ff27352e37433cd`.

Vault uses [GPL version 3](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md)
and the [corresponding source offer](GPL-SOURCE-OFFER.md). Provide matching
source for Vault, DesignKit and dependencies alongside each binary download.
The app and extensions include all three documents. Open **Settings → Open
Source Licenses** to read them in Vault.

The pinned official Swift build uses
`--cfg bitwarden_ensure_non_commercial`, rejecting SDK-license-only dependencies.
The `bitwarden-pm/bitwarden-license` feature is not enabled by the UniFFI build.
Bitwarden SDK License v2 is not relied on for Vaultwarden usage. The SDK is unstable
and unsupported for third-party password-manager clients.

`Packages/VaultCore/Sources/VaultCore/SDKMemory.swift` and
`Packages/VaultCore/Tests/VaultCoreTests/Fixtures/SDKFixtures.swift` adapt Bitwarden's public
integration-test code/vectors under GPL-3.0. The license is included at
`Configuration/LICENSE_Bitwarden_GPL.txt`. Preserve notices and comply with GPL
source/distribution obligations if sharing a compiled app beyond private use.

## Historical release notes

The entries below record validation at each release; the current status above supersedes them.

## Version 0.3 follow-up

OTP seeds and decrypted custom fields now reach the detail screen. Codes use only
Bitwarden SDK `generateTotp`, refreshing each second. Websites and notes have labeled
sections; an empty section means no value was returned, not a hidden UI section.
Hidden custom fields require reveal; linked fields without a value are marked as
linked. Face ID enrollment status updates immediately and can be disabled.

## Version 0.4: verification-code setup and AutoFill

The app registers `otpauth:` in `project.yml`, validates TOTP setup links, holds the
setup secret in memory, and asks the user to choose an existing login and confirm
save/replacement. Backgrounding cancels an unfinished setup. Unlock is available
inside setup; signed-out users must sign in and reopen the link.

Saving fetches the latest encrypted cipher, checks whether its current OTP changed,
encrypts through the SDK, and sends `PUT /api/ciphers/{id}` with `lastKnownRevisionDate`
and the SDK encryption context. Items with an existing item key retain their original
encrypted JSON, including passkeys, attachments and history; only TOTP changes. For
supported older unkeyed items, the SDK creates an item key and re-encrypts mapped
fields. Unsupported key migrations fail before any write. The composed payload is
decrypted and checked before sending. The confirmed encrypted server response is
merged into the shared cache. A cache failure after a successful write is reported
as saved-but-needs-sync, not as a failed save.

The extension advertises `ProvidesOneTimeCodes`, handles code-list requests, generates
the current code through the SDK after unlock, and completes with `ASOneTimeCodeCredential`.
Version 0.5 adds a metadata-only OTP suggestion index (see below).

Verified on iPhone 16 / iOS 27 simulator: Vault is selectable under **Set Up Codes In**,
Settings labels it as supporting codes, and an `otpauth:` link opens the setup sheet.
The eight SDK/validation tests pass. Real server saving and Safari code filling still
need a phone acceptance test; tests do not modify the user's vault.

On the test iPhone: open Vault 0.4, then reopen Settings → General → AutoFill & Passwords.
Choose Vault under **Set Up Codes In**. If the old list remains cached, quit and reopen
Settings. Open a website's authenticator setup link (or long-press its QR image), choose
the login, save, and finish verification on the website. For filling an existing code,
choose Vault from the verification-code provider picker on a matching website.

## Version 0.4.1: automatic Face ID in sheets

Code setup automatically attempts biometric unlock once when the app scene becomes
active. The AutoFill extension starts the same attempt after its controller appears,
using the extension lifecycle rather than the main-app scene lifecycle. Both paths
require an existing cache and enabled Face ID. Cancellation or failure leaves manual
Face ID retry and master-password unlock available, without a repeated prompt loop.
An already unlocked vault does not prompt. Device biometric behavior needs confirmation
on a physical iPhone; the existing eight SDK and validation tests pass.

## Version 0.4.2: show AutoFill results after unlock

The credential-provider view now observes Apple's `NSExtensionHost` activity
notifications instead of SwiftUI `scenePhase`. The privacy cover hides content when
the host resigns active, clears when it becomes active, and backgrounding still locks
the vault. This prevents an extension's inactive scene state from permanently hiding
its content. Empty results now say "No login found" or "No verification code found",
identify the requested host, and distinguish a missing website address. Matching
results also show the requested host. Exact-host matching remains unchanged.

The eight existing tests and both builds pass. In the iOS 27 simulator, a Safari
password form opens Vault's visible signed-out state (the simulator has no account).
Version 0.4.2 is installed on a physical iPhone; post-Face-ID results need device confirmation.

## Version 0.5: privacy-limited code suggestions

After login, unlock, sync, or saving a code, the main app replaces its entries in
`ASCredentialIdentityStore` with `ASOneTimeCodeCredentialIdentity` entries. Each entry
contains only a website hostname, a validated opaque item UUID, and the constant
label "Vault code". Item names, usernames, URL userinfo/paths/queries/fragments,
passwords, OTP seeds and generated codes are excluded. URI rules that require an
exact URL, prefix or regex are not indexed; never-match and reprompt items are excluded.
No password identities are registered. The encrypted cache remains unchanged.

Tapping a suggestion requests interaction, unlocks through Face ID or password,
rechecks its record ID and indexed host against the decrypted cache, generates the
current code through the official SDK, and completes the system OTP request. iOS controls
which website receives an indexed suggestion; this request API supplies the saved
identity, not an independent requesting-page URL. Deleted,
missing and nonmatching items cannot fill. The extension does not modify the index.

The index is replaced, rather than appended to, so sync removes obsolete entries.
Sign-out clears it first; a removal failure is shown and leaves the encrypted account
available for retry. The index contains no secrets and intentionally remains available
while the vault is locked. Settings shows refresh status and offers a retry button.

The extension now also declares the documented
`ASCredentialProviderExtensionShowsConfigurationUI` attribute. After updating, if iOS
still reports the suggestion store as disabled, turn Vault off and on under AutoFill
and finish its configuration sheet. Then unlock Vault to populate suggestions.
Website fields still need to be recognized by iOS as OTP inputs (typically
`autocomplete="one-time-code"`); Vault cannot force Safari to classify arbitrary fields.

Privacy tests inspect the identity properties and serialized archive. A simulator-only
integration test exercises replace/read/clear against Apple's store on an empty vault;
it skips rather than alters an existing signed-in simulator or existing identities.

Validation for 0.5: ten tests pass, including metadata archive privacy and excluded URI
rules. Apple's store integration test is skipped because this iOS 27 simulator reports
`isEnabled == false`, including outside XCTest, despite the enabled AutoFill switch.
The signed phone build succeeds. Real suggestion registration/filling needs confirmation
on a physical iPhone: open and unlock Vault, check Settings → Verification-code suggestions,
then focus a website's OTP field. No live vault credentials were used by the tests.

## Version 0.5.1: faster vault reads

Vault reads now run off the main actor using four bounded SDK decryption workers.
Immutable ISO8601 format styles replace creating multiple date formatters per item.
Unlock parses the encrypted sync payload once, overlapping that parse with biometric
Keychain access, and reuses the result for initialization and decryption. The extension
skips non-login/reprompt items; a selected indexed identity decrypts only its record.
Lock cancels the active read and the session generation guard prevents stale results
from publishing. No plaintext cache, new index fields, key reuse, or crypto was added.

On the same iOS 27 simulator, the synthetic 400-item decrypt/map phase measured
302 ms before and 27 ms after. Reading the selected record among those 400 took
0.5 ms. This measures vault reading only, not Face ID, extension startup, or real
phone end-to-end latency. Eleven tests pass, including selected/missing records,
corrupt-item isolation, cancellation and date parsing. The Apple index integration
test remains skipped on this simulator. Physical latency needs acceptance on a physical iPhone.

### 0.5.2 — Local AutoFill candidate lookup

The shared cache now includes a domain-to-opaque-UUID lookup, written atomically
with its encrypted vault snapshot. It contains no names, usernames, passwords,
OTP secrets/codes, or URL paths/query/userinfo. Main-app login, sync, and unlock
rebuild it; open and unlock Vault once after upgrading to populate an old cache.
The extension uses it to decrypt only candidate logins for the requested host,
then checks the decrypted URI with the existing matcher before showing/filling.
Missing, malformed, future-version, or incomplete lookups fall back to scanning.
Exact URL rules still require a final full-URL match in memory. The extension
continues to operate offline. This reduces decrypt work; it does not remove
extension startup, encrypted JSON loading, SDK initialization, or Face ID latency.

### 0.5.3 — Temporary AutoFill timing report

The test iPhone feedback found no noticeable improvement from 0.5.2. The extension now
shows an expandable, memory-only timing report for cache loading, controller
visibility, Face ID/Keychain, SDK setup/unlock, decrypt completion, and UI readiness.
It also reports whether the local lookup was used and candidate/cache counts.
Only fixed stage labels, elapsed milliseconds, and counts are collected; nothing
is written to a diagnostics file or sent over the network. Times begin when the
session is created, so iOS startup before the request is not measured. The lookup
is currently omitted if any item was skipped; the report can identify this fallback.

### 0.5.4 — Reveal the picker after successful unlock

The test iPhone's timing report showed items ready at 640 ms and UI observation at 643 ms,
but the host-active notification at 2948 ms. The privacy overlay was waiting for
that notification. Successful unlock now clears the content cover unless the
host entered the background. Resigning active still covers content; backgrounding
still locks the vault and invalidates pending unlock work. Navigation title and
Cancel remain outside the content cover. The temporary timing report remains to
verify this change on the phone; pre-request system startup is not measured.

### 0.5.5 — Compare without the extra local domain lookup

Removed the domain-to-ID lookup introduced in 0.5.2. On the next cache load,
Vault atomically rewrites any old envelope without that field, preserving the
ciphertext. Subsequent saves cannot recreate it. The password picker decrypts
eligible personal logins from the local encrypted cache, then matches in memory.
Direct requests for a specific credential still decrypt only that record. The
0.5.4 privacy-cover fix and temporary timing report remain for phone comparison.
Apple's separate OTP suggestion index is unchanged and still contains the approved
domain/opaque-ID metadata required for those suggestions.

### 0.7.0 — Read-only card, identity, and secure-note details

Encrypted card/identity/note fields are mapped into the official SDK, including old
field-encrypted items. Decrypted views remain in memory. Cards show holder, brand,
number, expiry and security code. Identities show all stored standard fields; card
numbers/security codes and identity document numbers require an explicit reveal.
Secure notes display their notes/custom fields without a login website section.
Unsupported newer item types are explicitly labelled as partially displayed.

Main-app reprompt uses SDK validatePasswordUserKey against the active user's key,
including after key-based unlock. Its returned hash is discarded. Authorization is
per item and per open detail screen; lock/sync clears it. A pending verification
cannot grant access after navigation or lock. Protected list rows hide usernames.
AutoFill still excludes reprompt-protected items until it has a separate verification
flow. Existing SDK OTP generation uses the same detail authorization check.

Fifteen focused simulator tests pass, including encrypted field mapping, reprompt
wrong/correct passwords, navigation revocation, and abandoned verification. Apple
suggestion-store integration remains excluded. Physical reading/reprompt acceptance
is still needed; no server items were created or edited by this change.

### 0.8.0 — Bottom controls, search, automatic unlock, and attachment reading

The app uses one navigation stack with Settings / search / Lock along the bottom.
There are no tabs or top lock/refresh buttons. Pull-to-refresh still syncs. Search
is memory-only, case/diacritic insensitive, and matches all typed words across name,
type, username, saved websites, and basic identity/cardholder fields. Passwords,
OTP secrets, notes, and custom fields are not searched. Protected entries match
only name/type. Lock/background clears the query and navigation state.

Face ID runs once on initial active entry and after returning from the background
when enabled. Inactive transitions caused by Face ID do not reset the attempt.
Cancel leaves password/manual retry available. Explicit Lock does not immediately
unlock again. Verification-code setup shares the in-progress app unlock. Settings
and attachment sheets also cover themselves while inactive.

Attachments use the SDK for metadata and authenticated buffer decryption. The app
gets a fresh signed URL from Vaultwarden and streams encrypted data, stopping above
10 MiB. Download URLs must use HTTPS and the configured server's host/port; external
object-storage hosts are not supported yet. Bearer tokens go only to the metadata
API, never on the signed download request, and redirects are rejected. Sessions are
invalidated after use. Decrypted content exists only in memory and is discarded on
close/lock/background. No Quick Look, export, sharing, or download-to-file API is used.

Use the copy button beside an attachment to copy its text for 60 seconds.
Vault accepts UTF-8 files up to 1 MiB without NUL bytes, regardless of extension.
This also works for read-only shared entries when you can view their secrets.

Preview supports PDFs rendered from an in-memory Core Graphics data provider,
images downsampled to 1600 pixels, and UTF-8 text up to 1 MiB. PDFs with encryption
are not opened; images show their first frame. Unsupported types show an explanation.
SDK attachment-metadata failures are reported instead of silently hiding all traces
of the attachment. Opening attachments needs network access; offline attachment
caching and upload are not included.

### 0.8.1 — Liquid Glass controls

Bottom Settings and Lock use native SwiftUI glass button styles with circular
shapes. The search field uses a Liquid Glass capsule in a GlassEffectContainer;
the flat material strip is removed. The vault root has no title/navigation bar,
and its list has a small top content margin. Detail navigation retains its title
and Back button. This release changes layout only.

### 0.8.2 — Website and item icons

When you opt in, login rows request favicons from the configured Vaultwarden server's
/icons/<hostname>/icon.png endpoint. Only the hostname is sent: no username,
password, URL path/query/userinfo or OTP data. Reprompt-protected rows use a generic
icon. Cards, identities, notes, and unavailable/offline website icons use native SF
Symbols. Requests use the existing ephemeral/no-disk-cache session, no bearer token,
no redirects, a 256 KiB response limit and an 80-pixel in-memory thumbnail. Row tasks
cancel on disappearance; the decrypted vault/cache format is unchanged.

The server sees requested domains and may cache icons/fetch websites according to
its icon-service configuration. External icon-service redirects are not followed;
those servers will show fallback icons. No direct third-party icon CDN is used by
Vault. Vaultwarden's standard cipher schema has no per-item custom-icon field;
custom icon overrides are not implemented and require a separate Vault-specific
storage design. Sources checked: Vaultwarden src/api/icons.rs and
src/db/models/cipher.rs, and the pinned SDK Cipher model.

### 0.8.3 — Full-width list, scroll edges, and app icon

Vault rows use the plain full-width list style. Native soft scroll-edge effects
blur content beneath the top safe area and bottom Liquid Glass controls; the top
effect appears after scrolling. Detail navigation retains its Back button.

The app icon uses the supplied Vault vector mark, black on an opaque white
background. Source: Artwork/Vault.svg. Run `swift Scripts/render-app-icon.swift`
from the project root to regenerate the 1024-pixel asset. iOS applies the icon mask.

### 0.9.0 — Personal login creation, editing, and generation

The bottom gear menu offers Settings and New login. Login details offer Edit after
any required master-password verification. The editor supports name, username,
password, websites (one per line), and notes. The official SDK generates passwords
with configurable length (12–64) and symbols. Generation changes only the draft;
Save sends the encrypted item. Drafts are memory-only and cleared on dismissal,
background, or lock. The editor uses no clipboard or plaintext file.

Updates fetch the current server item, reject a revision mismatch with the opened
local version, and submit lastKnownRevisionDate. Vaultwarden's current source has
a greater-than-one-second revision tolerance, so this is not a strict atomic
compare-and-swap guarantee. No automatic write retry occurs. A lost response tells
the user to sync/check before retrying. A confirmed write with a local-cache failure
is reported as saved, avoiding a duplicate create.

Existing keyed logins retain encrypted attachments, passkeys, custom fields, TOTP,
folder, existing password history, and unedited metadata. Unchanged website entries
retain their matching rules. Changed passwords prepend an SDK-encrypted history
entry. Existing key wrappers stay intact; the composed payload is decrypted with
the SDK before sending. Older personal logins are upgraded with the SDK before
editing, preserving OTP, custom fields, website rules, and password history.
Older entries with attachments, passkeys, or unsupported data remain blocked,
as do organization entries and blob encryption.

Validation: 20 simulator tests pass, including create/edit SDK round trips, opaque
metadata preservation, encrypted password-history recovery, unkeyed-item rejection,
and generator settings. Live server writes await user acceptance on a physical iPhone.

### 0.9.1 — Add control and branded unlock

The bottom bar is Settings / Search / New login (+). Settings opens directly;
manual Lock remains in Settings. The supplied vector mark appears on sign-in,
manual unlock, automatic Face ID startup, and the privacy cover, adapting to dark
appearance as a template image.

An unlocked app now locks when it becomes inactive (including entering the app
switcher), except during its own unlock operation. Backgrounding always locks and
invalidates in-flight unlock work. Foreground return automatically attempts Face ID
when enabled; a fresh launch starts locked. Each biometric Keychain read uses a
fresh LAContext and invalidates it after use. Master-password recovery remains
available. Cancelling authentication does not start a prompt loop.

20 simulator tests pass, including lock during unlock and subsequent recovery.
Physical app-switcher/Face ID behavior still needs acceptance on a physical iPhone.

### 0.9.2 — Add OTP and scan authenticator QR codes

New login / Edit login includes a masked authenticator setup field and Scan QR
code. It accepts setup keys or supported otpauth TOTP links. VisionKit scans QR
codes on-device; Vault does not capture photos, upload frames, open scanned URLs,
or log QR payloads. Camera permission is requested only on Scan. Unsupported or
denied camera access leaves manual entry available. QR replacement of a nonempty
draft code requires confirmation; Save is required to change the vault.

SDK validation/generation and encryption handle OTP values. Saving clears an OTP
only when its field is cleared. The existing suggestion refresh runs after saving.
Drafts, scanned secrets, and camera views are discarded when backgrounding or
locking. Only the camera permission alert is exempt from the inactive-state lock;
actual backgrounding always locks.

21 simulator tests pass, including OTP add/preserve/replace/remove, RFC code output,
and invalid-link rejection. Camera scanning and real server saving need the test iPhone
acceptance; the simulator has no usable camera scanner.

### 0.10.0 — Existing passkeys through the manual provider picker

The extension advertises ProvidesPasskeys and handles Apple's passkey list and
assertion requests. Select Vault manually, unlock using Face ID/master password,
and tap an existing passkey for the requested relying party. It reads only the
local encrypted vault cache; no extension network or persistent passkey identity
index is added. Combined website requests also show matching passwords; existing password-only
and OTP entry points remain available.

The official SDK decrypts passkey fields and produces authenticator data and the
signature using Apple's supplied clientDataHash. Vault checks exact RP ID, allowed
credential IDs, user handle when supplied, discoverability, current vault unlock,
and request lifetime. A candidate contains exactly one credential, so SDK selection
is bound to the tapped row. Completion is rejected after lock/replacement of the
request. No custom crypto, key serialization, hashing, or signing is implemented.

Scope: personal, non-reprompt, non-archived passkeys with a zero signature counter.
Legacy counter credentials require a separate sync/write design and are excluded.
Any SDK save callback fails rather than silently ignoring a required update.
PRF and largeBlob requests are explicitly unsupported. Creation shows an explanation
to use Bitwarden and sync. Unsupported/corrupt passkeys are omitted from the picker;
ordinary login reading remains independent of passkey parsing.

No passkey identities, usernames, user handles, or private keys are submitted to
Apple's persistent suggestion store. Completing an explicitly selected assertion
necessarily returns its credential ID, user handle, signature and authenticator
data to AuthenticationServices for the requesting website. Passkey private key
material and picker metadata remain in process memory and are discarded on lock;
Swift/SDK values do not provide a guarantee of immediate memory zeroization.

Validation: 22 simulator tests pass. Public official-SDK fixtures exercise encrypted
cache mapping, offline signing, challenge changes, RP/ID/user-handle mismatch,
non-discoverable/counter exclusion, stale authorization, and clearing on lock.
No real vault passkey was used or modified. Safari interoperability and manual
provider availability without an identity index still need physical iPhone acceptance.

### 0.10.1 — Vault rename, launch logo, and first camera use

The product, executable, extension/target names, source folder, and Xcode project
are now Vault. Bundle IDs, App Group, Keychain
service/access group, and encrypted cache filename keep their com.nckrtl.vault
compatibility values so an in-place update retains account data and AutoFill.

Camera presentation now waits for both foreground activity and an unlocked vault
after permission is granted. The scanner starts only once its view is visible and
its application is active, and resumes on activation. Background/lock cancels the
pending presentation. A lifecycle regression test covers the first-permission race.

A real LaunchScreen storyboard now displays the mark. Light/dark raster assets
rendered from the supplied vector replace runtime SVG use; the non-secret brand
mark is explicitly excluded from privacy redaction. The launch storyboard and
asset are included in the signed phone build. 23 simulator tests pass; first-use
camera behavior and the physical launch screen still need physical iPhone acceptance.

### 0.10.2 — Logo-only startup

Automatic unlock now shows only the centered mark, covering bottom controls as
well. The unlocking text/spinner is removed from startup; manual unlock/retry
controls remain available after cancellation or failure.

### 0.12.2 — domain matching and save recovery

Default/Base domain matching uses the public and private rules in the Mozilla
Public Suffix List bundled at Shared/Resources/public_suffix_list.dat (MPL-2.0,
source https://publicsuffix.org/list/public_suffix_list.dat, version 2026-10-07).
The list is public data and contains no vault-derived information. Missing list
resources fail back to exact host matching. Host/Exact/Never rules stay restricted.
Password/OTP AutoFill and password-save candidates share these matching rules.
The save sheet also allows a confirmed manual selection of an existing login,
and reconciles uncertain writes via a read-only sync before allowing completion.

Chrome 0.16.4 waits for same-account OTP filling before opening choices, and
uses the selected login on passive OTP requests. Picker text is 14px with a
white keyboard focus border. If enabled, website icons stream through the native app.

## macOS menu bar

Vault's shield sits in the menu bar while the Mac app runs, dimmed while Vault is locked.
Click it for **Lock** or **Unlock**, **Open** and the last three SSH requests. That list is
in memory only: it shows hosts and key names, and locking clears it. Opening the flyout never
activates Vault or raises its window; only **Open** and **Unlock** do.

During an [SSH grace period](#ssh-grace-period) the shield is full and drains to its hollow
mark. The agent's one timer runs about 14 times a second for that minute and stops with it.

## macOS SSH agent (0.20.0)

Vault reuses Bitwarden's official Rust SSH agent and encrypted memory store.
The official SDK decrypts native Bitwarden SSH key items (`type: 5`); no private
key files are exported. The **SSH keys** sidebar lists them separately, with
public key and fingerprint details that can be copied. On Mac, use **SSH keys → +**
to generate a key or import a private key from a file or pasted text. Passphrase-protected
keys are imported through the SDK. Personal keys can be renamed, have their notes edited,
or be explicitly replaced from their detail view. Reprompt-protected keys and shared keys without secret
view permission are excluded from agent use.

Enable **Settings → Startup → Launch Vault at login** to start locked in the
background after signing in to macOS. If macOS requires approval, use the Login
Items link shown in Settings. Explicitly opening Vault still follows Touch ID unlock.

Enable **Settings → SSH agent → Use Vault for SSH**, then use **Copy SSH
configuration** to obtain this Mac's absolute App Group socket path. Add the
resulting `IdentityAgent` to the appropriate host block in `~/.ssh/config`.
OpenSSH uses the first matching option; host-specific overrides remain effective.
For `ssh-add` or other agent clients, set `SSH_AUTH_SOCK` to that same path.

Closing the desktop window locks Vault but leaves its agent running. A locked
agent asks you to unlock Vault with Touch ID or your master password. Unlocking
and listing keys never approve a signature. The first signature needs an approval
for the selected key, which starts a grace period. Escape or close cancels.

#### SSH grace period

Approving a signature for a verified client lets that client use that key for 60 seconds.
The minute is fixed: later signatures do not extend it.

- A signature on this Mac is made at once. A popover under the menu bar icon names the host,
  or the app when the sandbox hides the host, and closes after 6 seconds.
- A forwarded signature waits 5 seconds in the same popover. **Cancel** denies every waiting
  request and ends grace; **Sign now** signs every waiting request. With less than 5 seconds
  of grace left it needs Touch ID.
- Another key or client needs Touch ID, and its approval replaces the current grace. A client
  that Vault cannot verify needs approval for every signature.
- **End grace**, the time in the flyout's header, locking, sleep, a change to the key and
  stopping the agent end grace at once and deny what is waiting.

The popover never takes keyboard focus. An open flyout shows waiting requests itself. A Touch ID
panel closes both when it opens; while it waits for you, new local signatures still show and the
flyout can still end the current grace. See [the grace review](security-review/67-ssh-grace.md).

Vault checks the local socket peer’s audit token and code signature. The prompt
shows the verified signing identifier and team when available. Otherwise it labels
the client unverified. Command names and a readable SSH host are hints only.
Agent traffic does not extend the idle timer. Locking, quitting, sleep and the
configured inactivity policy clear the agent keys.

**Settings → Recent access** shows the last 50 events on this Mac.
Each row names the client, operation, outcome and time. A credential release
is a separate event from an unlock. Chrome and Safari fills appear even if
Vault was open. A system passkey request appears as **macOS passkey sheet**
because the provider cannot identify the calling app. SSH uses the verified
signer when available and labels other clients unverified.

Vault keeps this history in its private preferences. It excludes websites,
hosts, account and key names, credentials, command arguments and process
paths. Only the operation and outcome go to the access log. Clear the list
in Settings or sign out to remove it.

Choose **Quit Vault** (Cmd-Q) to stop the agent. Click Vault in the Dock to reopen
its window. See the [combined approval review](security-review/44-combined-ssh-approval.md) for context
reuse, cancellation and the remaining physical Touch ID acceptance.

Ed25519, RSA SHA256/SHA512 and ECDSA are handled by the upstream implementation.
SSH agent forwarding is supported with `ssh -A` (or `ForwardAgent yes`) on the
hosts where you choose to forward it. Forwarding is recognized through cooperating
OpenSSH session-bind metadata. A tunnel that omits binding can look like a local
client, and then follows the local rules during a grace period. Forwarded prompts describe
the local peer on this Mac and, when readable, the first hop. Vault cannot
identify the final remote command or destination. The session-bind host
fingerprint does not authorize the final destination. Deny a request you did not initiate. Failed or malformed
session binding denies further operations on that connection. ECDSA, Ed25519 and
RSA SHA-2 host bindings use the existing upstream verifier implementations. The socket has mode 0600, and active/unsafe socket paths are not replaced.
Approval requests expire and are cancelled on lock. No decrypted user vault or
private-key material is written by this integration to disk.

Upstream version, GPL notices, the unchanged RustCrypto RSA correction and exact
integration patches are documented in `Vendor/BitwardenSshAgent/README.md` and
`Vendor/RustCryptoSshKey/VAULT-PROVENANCE.md`. Build with
`Scripts/build-ssh-agent.sh`, then `xcodegen generate` and the VaultMac scheme.

### SSH key management (Mac 0.21.0)

Key generation defaults to Ed25519, with RSA 3072/4096 and ECDSA P-256 options.
Generation and parsing use the official SDK. File imports use a temporary
security-scoped read grant, cap input at 64 KB, and never copy private keys to disk.
Drafts are memory-only and discarded on cancel/lock. Generated drafts and saved
entries offer private-key reveal and sensitive copy; no file export is added.

Editing supports personal type-5 ciphers. Name/notes changes on entries with an item
key preserve the encrypted SSH key and unknown fields verbatim. Simple legacy entries
are upgraded to an SDK-generated item key without changing the SSH key. Legacy entries
with additional encrypted fields are rejected until their migration is supported. Key replacement is explicit and
requires confirmation; it does not update remote authorized_keys. Fresh revision
checks prevent overwriting an entry changed elsewhere. Saves verify the encrypted
response through the SDK before updating the encrypted cache and agent. An uncertain
save blocks another attempt until sync, and stops serving an old key after an
uncertain replacement. Duplicate fingerprints in the current vault are rejected.
Shared SSH keys remain read-only.

### Personal attachments — Mac 0.22.0 / iOS 0.15.0

Open an entry → Attachments → Add file. Files up to 10 MiB can be attached to any
editable personal entry. Upload progress is shown; Cancel and vault locking stop
an active transfer. The row's action menu removes a file after confirmation.
Uploads use official SDK `attachments().encryptBuffer` for content, key wrapping,
and encrypted filenames. Only ciphertext enters the ephemeral HTTP session; no
plaintext temporary file, file cache, export, or private-key export is introduced.
Existing user-selected source files are read with temporary security-scoped access.

Vaultwarden's v2 reservation and direct multipart upload endpoints are used.
Reservation URLs are restricted to the documented per-entry direct endpoint;
redirects are rejected, and signed downloads never receive the account token.
The encrypted entry is fetched before changes; fresh key/revision/reprompt and
personal-write checks precede submission. Attachment writes never PUT the whole
entry, preserving login, OTP, passkeys and unknown fields. A server cipher refresh
and exact ciphertext download comparison confirm upload completion before the
shared encrypted cache changes. Removal requires the selected attachment metadata
to match and verifies its absence afterward.

Vaultwarden's attachment endpoints do not offer a conditional revision parameter.
Another client's simultaneous key/ownership change cannot be made atomic with
upload; post-write checks fail closed. Network loss/cancellation after reservation
may leave an incomplete attachment. Vault asks for sync/review, blocks new uploads
until sync, and allows explicit removal; it never silently retries or deletes a
possibly successful upload. Shared attachment writes remain unsupported. The SDK can upload
any file type; previews still support only PDFs, images and bounded UTF-8 text.

## Tags

Entries can have overlapping encrypted tags such as Orbit and Laravel Cloud.
Use **Tags, fields and folder** to assign them and **Tags** above the list to match
any or all selected tags. Offline edits and conflict review use the existing
pending-change queue. [TAGS.md](TAGS.md) documents storage, compatibility and limits.

**Tags → Manage tags** previews rename, merge, delete and bulk assignment across
entries. Deleting a tag keeps its entries. Changes save per entry; a partial failure
shows what was confirmed saved and requires a fresh preview before retrying.

## Delete a folder

Open **Folders**, select a folder, then **Delete folder…**. The preview lists its
entries. **No folder** keeps active entries; **Trash** is an explicit alternative.
Entries already in Trash stay there. Tags and entry contents are kept.

The operation can wait offline. **Pending changes** shows confirmed progress and
lets you stop the remaining work. The folder stays until entry changes are
confirmed. If anything changes, sync, stop the old operation, and open a new
preview. Existing drafts and restricted entries must be resolved first.

Each server write is separate. Folder deletion and Trash have no server revision
precondition, so another client can race the final check. See
[the security review](security-review/34-folder-deletion.md). Vault keeps an account envelope and
one protected file per operation under `pending-ops/`. New drafts, replacements
and folder jobs share a 16 MiB encrypted payload limit. A damaged record stays
isolated until you discard it. Older ambiguous creates require review before
**Save as New**. Sync or discard all pending changes before installing an older build.

## Shared organization entries

Create a login or secure note and choose **Save in → Vault → Organization · Collection**.
Only collections with permission to edit and view contents appear. Existing shared
logins and notes expose **Edit** and **Tags, fields and folder** when allowed.
Ownership and collection membership stay fixed. Manage-only, view-only and hidden
contents never bypass the edit/view checks.

Shared saves need a connection. Vault refreshes permissions and checks revisions
before saving, then syncs to verify the result. A conflict keeps the draft for review
while access remains. Shared changes never enter the offline queue. An uncertain
save locks Vault and requires online unlock and inspection before another attempt.

Tags on shared entries change for everyone with access. Folder/favorite choices
apply only to you. Before deleting a folder that contains shared entries, move them
to **No folder** through the online properties editor, then preview deletion again.
Other shared types, collection transfers and shared offline editing remain deferred.
See [the security review](security-review/35-shared-editing.md).

## Neutral appearance

Every app uses DesignKit's fixed neutral appearance: ink primary actions and neutral
selection. Settings has no Theme section or accent picker. Switches are system green
when on; iOS uses the native full size and macOS keeps the compact DesignKit size.
Old stored accent preferences are unused and left in place.

For active native Mac switch captures, run the Debug executable with `VAULT_UI_DEMO=1`,
`VAULT_UI_SNAPSHOTS=-` and `VAULT_UI_NATIVE_TOGGLE_SNAPSHOTS=1`. It emits eight
base64 PNG records on stdout: Settings on, off, Recent access and bottom in light and dark.

For the access request window, run `Scripts/mac-browser-snapshots.py --surface access
<Vault.app> <dir> ssh-unlock ssh-sign ssh-sign-password ssh-password-filled ssh-password-error no-app guessed long`.
The fingerprint circle and password capsule use native regular Liquid Glass in
both appearances, including the system's Reduce Transparency treatment. A trailing
X clears a nonempty password and returns focus to the secure field. Escape clears
nonempty input first; a second Escape cancels. Close always cancels, and Enter
submits without a button.
Debug demo captures use a static system fingerprint glyph only for layout. The
`ssh-native-control` fixture retains the real Apple view without evaluation;
neither fixture proves physical Touch ID or protected Keychain access.
ScreenCaptureKit captures only the public-fixture window; real vault data and services stay unused.

SSH unlock evaluates the biometrics-only policy after the embedded Apple control
is attached, then requires the protected Keychain read with that same context.
The data read cannot show a second UI and still enforces the stored
biometryCurrentSet ACL. See [the read-order review](security-review/45-biometric-read-order.md).
Headless T3 artwork is conditional on readable executable metadata and an installed
T3 app; it never changes the CLI's approval identity. The exploratory unrelated-
process code-metadata lookup had mixed results and did not establish recovery of
hidden paths; that fallback was removed. Host path/icon behavior remains unverified.
