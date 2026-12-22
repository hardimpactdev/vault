# Browser-only activation and identity choice after unlock

This slice follows 526c3fc and retains the manual-lock lifecycle and e7020f8's
constant slow watermark motion. No credential storage, cryptography or auth
policy changes occur.

## Confirmed causes and behavior

Both request presenters called NSApp.activate, which can raise the application's
main window as well as its key window. The delegate treated that activation as
desktop intent. MacContentView also calls coordinator.activate independently
from phase, appearance, app notifications and busy changes.

The shared popup factory now makes a floating nonactivating NSPanel that can be
key but cannot be main. It does not activate Vault. Normal-level nonactivating
panels stayed behind the independent browser fixture in a native prototype;
floating panels remained above the browser without raising the desktop. The
common presenter clears restoration only for already-hidden titled non-panel
windows, preserving visible desktop windows and their order. canBecomeMain is
false while hidden, so that dynamic property cannot identify hidden desktops.
When the app itself is hidden, it is unhidden without activation and the captured
hidden desktops remain ordered out. A KVO regression rejects even a temporary
hidden-desktop visibility transition.

The coordinator rejects request-owned activation centrally, protecting all
consumers, and DesktopUnlock also blocks competing work during any such panel.
Explicit reopen bypasses that activation rejection without starting competing
authentication. Browser/login cold launches suppress the default SwiftUI scene
instead of opening and hiding it. Commands installs SwiftUI's openWindow action
even when no scene exists; explicit Dock/reopen or Open Vault creates/brings
forward the actual scene. Testing found that suppressing default launch without
this explicit action prevented cold-start reopen. The launch predicate is static
and does not initialize a real shared session in demo mode.

ChromeFillController previously auto-used the sole matching key after unlock.
It now keeps a request-local selection requirement if the get needs or joins an
unlock, or choose was requested. Trusted notice/inline Unlock sends the existing
choose=true bit, covering a shared-session change between the click and RPC.
The resulting identity picker waits for selection even with one key. An already
unlocked explicit get with choose=false retains its direct single-key path.
Chrome version is 0.24.7 so reinjection distinguishes older content scripts.

## Security boundaries

There is no general selection/authentication permit or cache. Passive lookup,
conditional/native-browser ownership, same-document/origin checks, trusted iframe
interaction, abort/navigation/replacement/deadline and fallback guards remain.
Unlock with no pending ceremony starts no passkey get or signature. Cancellation
continues to revoke only an owned provisional unlock; no promotion policy changed.

The real embedded Apple control, attach-before-evaluate, biometrics-only policy,
same-context protected read, stored biometryCurrentSet ACL and SDK/session validity
checks are unchanged. No login/watch fallback or second Keychain UI is added.

## Evidence and limits

ChromeActivationTests uses the real AccessRequestPanel/factory, coordinator and
MacContentView observers. An independently launched harmless native application
stands in for the browser, with no network, accounts, real Chrome or Keychain.
Window-server ordering, frontmost PID, desktop visibility (including transient
KVO changes), inactive desktop owner, unchanged unlocked fixture session and
explicit coordinator intent are checked for visible, ordered-out, closed and
app-hidden desktops. The fixture is built under the owned Mac build directory
by Scripts/build-chrome-focus-fixture.sh before required Mac tests.

The SDK/framed-bridge round trip checks locked, joined, choose=true and ordinary
unlocked requests: unlock continuations retain one identity and do not sign
until selection, while the unlocked negative control presents zero windows.
Existing signatures are independently verified. Actual cross-world extension
fixtures check choose intent on trusted notice/inline Unlock and unchanged
unlocked/passive paths, along with the existing lifecycle/security negatives.

A separate actual Debug demo cold launch uses --browser-session: window-server
inventory shows only a 360-point popup. open -a on that exact running bundle
sends the actual reopen event, then inventory shows the new 894-point SwiftUI
main window. No raw main window or direct openWindow call is used by that proof.

Native light/dark fingerprint, empty/filled password and sole-identity picker
PNGs were inspected. Fingerprint glyph and Chrome artwork are
explicit public demo fixtures. The signed Release retains Apple's real control.
Physical Touch ID/protected read/prompt behavior and installed Chrome/site
acceptance remain separate; an actual X click is still unverified. No automated real account or authentication occurs.
