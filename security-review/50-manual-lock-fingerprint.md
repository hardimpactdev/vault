# Manual desktop lock: ready fingerprint and mount ownership

The prior coordinator forced showPassword=true before VaultSession.lock(). Its
setter tried to prepare while still unlocked. Also, activate() returned for an
unlocked session after marking only the coordinator active; DesktopUnlock could
remain inactive. Subsequent locked-view mounting then failed the active gate and
rendered only the title. Coordinator-driven fixtures exercise this exact order.

Lock now retires the old desktop request, locks the session, then synchronizes
the owner's activation and prepares the locked surface. Manual lock requires
new input, including after deactivation/reopen: it cannot immediately unlock
itself through an automatic evaluation. Repeated lock behaves the same way.
SwiftUI lock mounts have an identity, so an outgoing opacity transition cannot
retire a newer mount. Native visibility remains separate from subtree presence.

When biometrics are available, the idle ready action uses the system touchid
symbol in the existing genuine glass circle, with accessible label/default
Return action and a visible Use master password action. There is no active
SSHApproval or timer while idle. Input creates a fresh request and rechecks
account identity, active/visible/mounted state, busy/external ownership and
biometric availability. The ready glyph is replaced by the real Apple control;
that control binds the request LAContext and attaches before evaluation. This
intent is not generic authorization and is not reused across requests.

Transient busy/external ownership uses the existing password surface, without
biometric probes or authentication. When it clears, only an idle empty temporary
password request can become ready. Typed input, password submission, explicit
fallback or Escape consumes the preference; active work is not replaced. Native
busy and external-panel changes refresh this state. The observer does not close
or cancel an external request. Idle ready intent survives hide/deactivate/remount;
an actual pending attempt is still revoked and does not auto-repeat.

SDK unlock, Keychain ACL, biometrics-only policy, same-context protected read,
deadlines, stale-result checks and scoped cancellation remain unchanged. Existing
consumer-commit tests cover self-disappearance and external unlock ownership.
Password Enter, X/refocus, incorrect-password retry and Escape remain shared.

Native unlocked-to-locked captures also reproduced a blank outer watermark.
The geometry callback measured900x600 with52 cached drawings, but the Canvas
read layout.drawings only inside its escaping drawing closure. Capturing that
cached array in the owning view body, outside TimelineView and Canvas, makes it
an explicit drawing dependency. Capturing only inside the timeline builder still
failed. The base outer-band path pixel count was0; final native remount counts
are40,091 light and40,088 dark (threshold>2), with all ten final captures passing. Geometry is still computed only on size changes, not frames.
Rates, opacity and approved contours are unchanged.
No iOS or extension behavior changes. The cumulative bundle includes e7020f8's removal of the motion speed boost; that change is not reverted.

Focused regressions cover real coordinator activation/lock, repeated lock,
unmounted/inactive/remounted surfaces, stale outgoing disappearance, unavailable
biometrics, deferred busy/external owners, deliberate fallback, native Return and
same-context attachment, duplicate input and relock with delayed completion.
The activation environment is explicitly injectable for offline fixtures; normal
XCTest/demo coordinators still suppress desktop activation by default.

Native light/dark public-demo captures cover ready, active fingerprint layout,
password empty/filled/error. The ready glyph is the product action; the active
DEBUG fingerprint is a layout fixture. No physical sensor or real Keychain read
is automated, and an actual X press is not automated. Physical
Touch ID/read/prompt suppression and installed app behavior remain acceptance checks.
