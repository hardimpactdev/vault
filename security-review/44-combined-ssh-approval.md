# Combined native SSH approval — 2026-10-30

The SSH requester and authentication now share one native 360-point panel. The final light/dark captures were accepted in review. No WebView, Node runtime, or preview
authentication toggle is included in the product.

## Authorization and lifetime

One request owns its LAContext, embedded LAAuthenticationView, deadline and unlock
permit. Evaluation starts only after the real control belongs to the visible
window and has nonzero bounds. The Apple control retains its native accessibility
and interaction. A capability check excludes unavailable, unenrolled or locked-out
biometrics. A failed protected-key attempt falls back to master password in the
same panel. A Mac login password or Apple Watch is not a fallback.

The original ACL metadata preflight required interaction on the host and prevented
the intended evaluation. The follow-up in review 45 removes that probe: evaluate
the biometrics-only policy on the attached context, then pass that same context
to SecItemCopyMatching with interactionNotAllowed=true. Policy success alone
cannot unlock; the stored item's ACL must release its data and SDK initialization
must succeed. The biometryCurrentSet ACL,
device-only accessibility, service, access groups and legacy copy/delete behavior
remain unchanged. Existing non-SSH reads still own and invalidate their contexts.
The supplied context is invalidated by its request rather than by the read.
The synchronous policy evaluation waits on a worker, never the main/UI thread.

VaultSession checks an independent request permit, Task cancellation and session
generation before publishing client/isUnlocked/decrypted state. Cancelling an
owned unlock revokes that operation; it cannot cancel a different unlock. SSH
refuses a busy session instead of borrowing another operation's authentication.
Lock invalidates pending unlock and signing permits. Existing sleep, screen-lock
and shutdown paths feed that cancellation boundary. Escape is handled by the
request window before its focused control. As of the glass follow-up, nonempty
password input consumes Escape by clearing and refocusing the secure field;
Escape with empty input cancels. Native close always cancels, even with text or
authentication pending. Auto-repeat Escape is consumed without a second action.
The native window, cancelOperation and SwiftUI exit command share that one route;
the native key event does not also reach SwiftUI. The accessible trailing X clears
and refocuses without authenticating, and is disabled during an attempt. Password
input clears on submission, result and cancellation. SDK/Swift String copies do
not promise immediate zeroization.

Rust retains the 60-second deadline from request creation, including queue time.
Swift uses the earlier of 55 seconds and the remaining native lifetime minus one
second. Rust pending checks reject expired/disconnected requests. A rejected native
answer revokes any unlock owned by that request. Epoch, permission,
cancellation and session checks reject delayed completions. Concurrent calls
cannot replace the requester.

(Superseded by [67](67-ssh-grace.md) for verified clients.) Every signature needs its own approval for the selected key. Neither unlock nor
public-key listing grants signing access. This applies to local and forwarded
requests. The socket peer’s audit token identifies the process for code signature
validation. Command names and ancestry provide display hints only.

## Rendering and evidence

The native watermark contains the accepted SVG's precomputed contour coordinates
and original inner logo geometry. Its source checksum is recorded in
SSHApprovalPattern.swift. It uses normal offsets, constant faint ink and solid
partial highlights, with no gradients. Evaluation start/end changes speed from
14.0625 to 140.625 points/second without resetting phase. This signal comes from
LA evaluation, never from finger contact. Reduce Motion and window occlusion pause
motion; paths and lengths are cached.

Debug demo mode alone substitutes a static system touchid glyph so VM captures
show the intended layout. It never authenticates or reads Keychain. Release
contains only the real Apple control. The separate ssh-native-control fixture
confirms an attached 32-by-32-point Apple view with the same context; it deliberately
does not evaluate biometrics. That diagnostic is not sensor or prompt evidence.

Evidence covers full VM suites, focused lifecycle/SDK checks, Rust tests and final captures. Raw PNG modal surface pixels are #fafafb
and #29292c. App screenshots use the VM's Apple Virtual color profile. Review accepted the generic, selected-key and password-error captures. Native
close/Escape, nonzero Apple-control bounds/context identity, cancellation, stale
results, password retry, single-signature scope, forwarding and deadline guards
have fixture tests. Shared unlock/Keychain tests also run on iPhone and iPad.

## Physical acceptance still required

Use a disposable account/Keychain item, not automated access to a real vault:

- Confirm the real Apple glyph and one biometric action in the requester panel,
  with no second system prompt, for both locked unlock and unlocked signing.
- Confirm the actual biometryCurrentSet item can be read with the evaluated
  context and cannot be read after denial. Check enrollment changes and lockout.
- Exercise close, Escape, deadline, lock and sleep during evaluation and delayed
  unlock work. No late session or signature may succeed.
- Check fallback and retry, VoiceOver, Reduce Motion, Reduce Transparency and
  focus return on hardware. Confirm two apps cannot share an approval.

VM builds, injected ACL calls, static demo glyphs and SDK fixtures cannot establish
physical fingerprint behavior, prompt suppression or an actual protected read.
Embedded
iframe support and shared offline editing remain deferred.

## Native glass follow-up — 2026-10-31

The fingerprint container is `.glassEffect(.regular, in: Circle())` in both
appearances; password input uses the same system effect in `Capsule()`. System
glass owns transparency accessibility rendering; no custom blur, fill, border or
shadow imitates it. The real Apple control and request-owned context are unchanged.
The new nonempty-password demo uses only a fixed public fixture. Tests cover the
clear action/focus, native secure-focus Escape, cancelOperation, close with text
and rejection of delayed authentication success. Hardware acceptance remains
separate from these UI/lifecycle fixtures.
