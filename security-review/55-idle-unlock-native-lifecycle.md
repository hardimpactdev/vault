# Idle unlock: embedded authentication lifecycle — build 118

Build 117 was reported to crash on macOS 27.2 when unlocking about 30 minutes after launch, after Vault had been left locked. The supplied
stack ends in AppKit's assertion that a window may have only one occlusion
detection view, from an LAAuthenticationView active-mechanisms update. The SSH
private-key export slice did not change these unlock consumers.

## Evidence and limits

The old shared wrapper created one fixed-context native control in init, ignored
updateNSView and had no dismantling. Desktop listening expires every 55 seconds
and renews its request. Desktop and Chrome passkey views used changing SwiftUI
identities, permitting outgoing and incoming native hosts to overlap.

A signed native-window regression against unchanged main 4a2cc31, plus only the
new test, retained an outgoing host while mounting its replacement. It observed
two real LAAuthenticationView controls in one window. The incoming attachment
callback ran while the outgoing control still had that window. Five assertions
failed. This demonstrates a lifecycle defect; it does not reproduce the reported AppKit assertion or prove which hardware callback triggered that crash. The VM has
no physical Touch ID sensor. No private class, selector, KVC or exception handling
is used by the fix or tests.

## Public API and fix

Apple documents pairing LAAuthenticationView with a context, attaching the view,
then evaluating that context when the view appears:
https://developer.apple.com/documentation/localauthenticationembeddedui/laauthenticationview
The installed public SDK header makes context read-only. Replacing the context
requires replacing the control. AppKit documents window-change callbacks,
including reparenting and removal:
https://developer.apple.com/documentation/appkit/nsview/viewwillmove(towindow:)
LAContext.invalidate stops pending evaluations and makes the context unusable:
https://developer.apple.com/documentation/localauthentication/lacontext/invalidate()

The wrapper now updates its context and callbacks, and dismantles explicitly.
It creates native controls only in a window. A main-actor weak window/host map
retires an outgoing native control synchronously before the next one attaches.
Retirement detaches the control, removes constraints, invalidates its context and
revokes queued attachment callbacks. Retained superseded hosts cannot reclaim the
window on layout or a same-context update. Separate windows keep separate owners.
Desktop and Chrome renew through a stable SwiftUI host; each request still gets
a fresh LAContext and a fresh native control. The current request, window owner,
revision, visibility, exact context and nonzero bounds gate attachment callbacks.

A current host can be reparented without MacUnlock disappearing. Detaching makes
that context terminal. A queued, identity-checked detach callback explicitly
retires the desktop request and prepares a fresh context; it never silently
reattaches an invalidated context or waits for the 55-second deadline. Normal
SwiftUI dismantling suppresses that callback. The desktop owner preserves a
committed owned unlock. Request panels otherwise cancel a still-current detached
biometric approval, retaining their existing cancellation/fallback handling.

## Regression coverage

Six native tests mount real Apple controls in NSWindows. They cover overlapping
hosts, immediate context replacement before a queued callback, native evaluation
on an invalidated old context (denied with invalidContext), dismantling, detach /
fresh-context reattach, obsolete current predicates, separate windows, and old
host updates after takeover. The actual MacLockScreen consumer runs eight
one-second idle expiries. It keeps the same host, binds each current request's
context, detaches every outgoing native control, and rejects delayed old success.
The same test removes/reinserts only the native host, with no MacUnlock
onDisappear, and verifies immediate fresh-context recovery. It also checks
password switching, Escape and deactivation/reactivation. Production's 55-second
lifetime is unchanged; the accelerated test does not simulate a physical sensor
or claim a 30-minute hardware reproduction.

Existing automatic unlock, SDK commit/consumer disappearance, browser ownership,
password retry, Escape/close, cancellation and stale-result tests remain required.
Biometrics-only evaluation, same-context no-UI protected read, stored
biometryCurrentSet ACL and SDK/session guards are unchanged. No popup replacement,
new authorization cache, Keychain migration or forwarding change is introduced.

52 focused signed tests passed. Native light/dark desktop, SSH/password and
Chrome lock captures were inspected. Static fingerprint fixtures prove layout;
the real Apple-control fixture has no glyph on this sensorless VM. iOS UI is
unchanged. Physical Touch ID, the exact idle
crash, protected reads, prompt count and cross-device acceptance remain separate.
