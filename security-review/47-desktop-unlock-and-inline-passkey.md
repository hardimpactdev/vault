# Desktop unlock, rendered watermark and scoped passkey continuation

This build report is historical. [The current passkey rules](62-mac-host-and-passkey-flow.md)
require a native action even for one match.

The main desktop lock window now owns embedded authentication. Activation queues
one automatic attempt; repeated scene/delegate notifications before mounting do
not consume it. The native Apple control attaches its request-owned LAContext
before evaluation. The shared biometric-only policy, same-context protected
Keychain read with interaction forbidden, stored biometryCurrentSet ACL and SDK
initialization remain unchanged. This slice adds no cryptography or Keychain path.
First-run sign-in and the main window dimensions remain unchanged.

The desktop owner checks its epoch, encrypted account identity and mounted,
visible, active surface. It retires its own attempt on close, hide, account change,
lock, sleep, deactivation or deadline; it cannot cancel a browser/SSH owner's
session. Escape clears a nonempty password and refocuses; empty Escape cancels the
attempt and leaves a fresh password surface in the open desktop window. Password
retry, Enter and X use the shared glass capsule. Biometrics use the shared genuine
glass circle and real Apple control, without disabling that control while busy.
An unreadable saved cache retains its safe error and account-recovery action;
there is no stale key/cache fallback.

VaultSession publishes isUnlocked before its post-commit awaits complete. Removing
the locked SwiftUI child at that publication preserves only the request that owns
the committed session. Actual native window hiding still revokes it. A shared
external unlock removes the desktop child without granting it ownership or
revoking the external session. Public SDK tests exercise these consumer orderings,
including app deactivation before and after commit. Native secure-field Escape
and orderOut tests cover the real window event/visibility path. Subtree presence
and native visibility are independent; an initial unshown-window callback cannot
consume queued automatic activation. Returning from account recovery remounts
controls in the same visible window.

## Watermark rendering evidence

The old TimelineView ignored its context; Canvas captured no changing timeline
input. Native popup captures reproduce stationary highlight sections on the base
renderer from 7e0098d. Capturing timeline.date outside Canvas makes that input an
explicit drawing dependency. Geometry, opacity and motion rates are unchanged:
14.0625 pt/s normally and 140.625 pt/s during authentication evaluation. Motion
math still preserves phase on speed changes. Evaluation is not a sensor-contact
event. Reduced motion or a hidden surface pauses the timeline.

The same public native popup fixture produced two frames 0.6 seconds apart.
Excluding foreground, glass and window controls, base normal/fast pairs each have
zero changed path pixels; new normal/fast pairs have 811/2080. Hidden cached native
view and injected Reduce Motion pairs each have zero changed path pixels. The VM
system Reduce Motion value was false. The baseline uses the exact base watermark
renderer within the new fixture, not an entire base application build. Visible
frames use ScreenCaptureKit; hidden frames are explicitly labeled native view
cache captures. These prove rendered movement and pause in the VM, not physical
Touch ID. Native isVisible observation also fixes a measured orderOut case where
the occlusion flag stayed stale and no occlusion callback refreshed visibility.

## Chrome 0.24.6: one inline interaction, one existing explicit ceremony

The fixture reproduces a pending no-gesture explicit WebAuthn get remaining a
passive list after a separate inline login-field Unlock. The existing passkey
notice Unlock already uses the native sole-match fast path. The isolated
ready/start get route now marks its passive offer explicit; page-authored
conditional-channel explicit flags are normalized to false. Invocation alone
still grants no signing or unlock permission.

A trusted protected login picker Unlock snapshots only an already pending explicit
offer in its exact tab/document/URL (therefore origin). After verifyInline and
liveDocument, both objects, port identity and unconsumed state must still match.
Only then does it destroy the inline picker and replace that offer's passive
connection with passkey-get/allowUnlock. Native code already auto-uses a sole
match, retains multiple choices, and offers another provider. The offer's original
deadline remains. No interaction cache, new permit, selection replay or save
continuation is introduced. Passive/conditional discovery, shared desktop unlock,
load/recovery, newly arriving requests and other documents cannot inherit this
interaction. Repeated click/disconnect cannot replay it.

Cancellation marks only the authenticated top-level sender's existing offer
closing synchronously, before asynchronous document validation. All starts,
notice actions and native metadata/result callbacks check this revocation,
including after awaits; EOF during closing cancels rather than starting another
provider. Controlled tests deliver native ok before/after delayed cancellation
validation and EOF, proving no late result or handoff. This closes an ordering
race reproduced during implementation. Origin/rpId, allowCredentials, document,
abort/timeout, native SDK filtering and original-provider guards remain intact.

## Verification and limits

Focused signed Mac suites cover desktop lifecycle, SDK fallback/retry, real
consumer commit transitions, concurrent external ownership, secure Escape,
hide/reopen, unreadable cache and existing SSH/session regressions. Cross-world
fixtures execute background, isolated content, main-world WebAuthn and picker
scripts with controlled public transport. They cover inline transfer without a
passkey-row selection, synthetic clicks, conditional flag injection, wrong
origin/tab/document, abort, navigation, replacement, delayed cancellation,
disconnect, no-match/unavailable fallback and unrelated shared unlock.

Twelve main-window PNGs (Touch ID layout, password empty/filled/error, account
recovery and first-run in both themes) were inspected. Debug uses a static system
fingerprint glyph for layout only; production retains the real Apple control and
context. An actual X-button click remains a separate acceptance check; model/refocus and native Escape tests do not claim it.
No iOS UI changes occur; simulator regression
coverage remains required because VaultSession is shared.

Accept the 0.24.6 extension update once in a fresh public test document. Then start
an explicit pending get while locked and use inline Unlock without refreshing:
sole match continues, multiple matches keep choices, and another provider remains
available. Conditional/shared-unlock discovery must remain passive. Installed
Chrome/site acceptance and physical Touch ID, protected read and suppression of a
second system prompt remain user checks. No real account or host authentication is performed by this slice.
