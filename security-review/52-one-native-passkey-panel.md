# One native Chrome passkey panel: feasibility
Chrome's extension owns the tab ID, window ID, document ID and request token.
Use chrome.windows.get bounds and focus/state plus chrome.tabs.get active state.
Read outerHeight/innerHeight in the isolated top-frame world, corrected by tabs.getZoom.
Position the native panel 16 points from the window right and 16 below that inset.
Chrome does not expose the content rect: the vertical estimate includes its bottom border.
This is normally within a few points; fullscreen uses the current viewport dimensions.
Window coordinates are desktop DIPs; convert the top-left origin to AppKit points.
Refresh bounds/state while a request lives and immediately on Chrome window/tab events.
Use NSWorkspace frontmost-app and active-Space changes to hide on app/Space switches.
Check Chrome's on-screen window bounds through CGWindowList; no pixel capture is needed.
A nonactivating floating panel may join Spaces only while its owning window is visible.
Keep one NSWindow and one 360-point native surface through unlock, choices and errors.
Suspend request-owned authentication when hidden; restart only when visible, never password fallback.
Use SSHApproval and ApprovalAuthenticationView, with a fresh context after a deadline.
Native selection requires a fresh extension document/token/port check before SDK signing.
Navigation, replacement, abort, EOF, close and request deadline revoke the entire attempt.
No crypto, account data, main-window activation or DesktopUnlock changes are needed.

## Implemented boundaries

The extension sends bounded geometry on its existing native connection, every
500 ms and on tab/window/zoom changes. Native presentation expires after two
seconds without an update. Window-server owner/bounds and NSWorkspace focus/Space
checks independently gate visibility. A panel taking key focus from Chrome does
not hide itself; the tab must still be active and the owning browser window must
still be frontmost. All states use one 360-point MacPopupWindow and native surface.
The top edge remains fixed when the contents change. Native code binds the
matching window-server ID on first presentation and follows that window's live
frame every 100 ms, including while Chrome has not yet committed extension
bounds after a drag. A different frontmost window cannot inherit the panel.

Conditional and no-gesture offers now request the native picker directly.
This intentionally replaces the earlier protected-iframe Unlock interaction:
a visible locked attempt starts embedded authentication automatically. For the [public release](62-mac-host-and-passkey-flow.md), both conditional
and explicit offers require a native choice on an unlocked desktop. An unlock
inside the same panel can confirm a single match.

Selection sends a per-attempt confirmation nonce to the extension. The exact
document, URL, token, live port and revision must still match before it replies.
A tab/focus event during validation cannot restore signing authority. Native code
checks the nonce, monotonic geometry and visibility again and composes that check
with the SDK session-generation authorization. Abort, navigation, replacement,
EOF and Close retire the request and suppress late replies. No cryptography,
credential serialization or writable toJSON behavior changed.

SSHApproval and ApprovalAuthenticationView provide the existing request-owned
LAContext and protected read. Hiding retires only this panel's active attempt;
visible deadlines renew it using SSHApproval.timedOut. Other cancellation while
visible selects password instead of reprompting. Password fallback survives renewal and return.
The request's original 115-second lifetime remains bounded. DesktopUnlock.swift
is unchanged.

## Placement and verification limits

Chrome exposes window bounds, not a content rectangle. The isolated viewport
measurement is corrected with tabs.getZoom; Chrome's bottom border can still
offset the vertical placement by a few points. Actual multi-display, fullscreen,
Spaces and moving Chrome acceptance remain unverified in this VM. The real
window-server test uses the existing independent native browser-window fixture.
It proves native app switching, live window movement, ownership and no hidden-desktop reveal; it does
not claim a live Chrome integration result.

Chrome was not installed in the test VM.
No over-Chrome PNG was produced. Six native captures cover locked, identities and
error in light/dark, using public demo entries, public Chrome artwork and an
explicit static fingerprint glyph. They do not prove real Touch ID, protected
Keychain reads, installed extension behavior or relying-party acceptance.

## Keyboard focus validation (2026-11-01)

Base main: 1bafdc8e150a51b39a4021a1a1cb8a9a833a15d0.
This follow-up replaces the first-show/re-show key-window behavior in f6aceb4.

The initial native request carries focusPanel=true only for an explicit ceremony.
Conditional and no-gesture offers send false; missing values default to false.
The native panel consumes that permission on its first visible presentation.
Every later presentation uses orderFrontRegardless, even after an explicit
ceremony or an earlier click. State/confirmation messages cannot grant focus.
MacPopupWindow keeps its existing hidden-desktop protection and activation owner
scope, with a new takingKey overload; other callers retain their old behavior.

The current-state predicate accepts Chrome's focused-window state for non-key
presentation. The key-window exception now also requires a visible panel, and
still requires active tab, unexpired lease and the same native Chrome window
frontmost. It only covers the deliberate transfer of focus to the native panel.

### Proof

The independent native browser fixture retains its key-window state on passive
show and tab/app return. However, that per-process flag can also stay set when a
nonactivating panel takes keyboard focus. We therefore also ran a direct typing
probe through GUI automation. The fixture received a on initial
show, b after tab return and c after app return. After an AppKit-dispatched panel
click, typing x did not reach the browser; its text stayed abc. Escape then
closed the clicked panel through the actual window event path.

The live probe is opt-in: create the test hook file
`.build-panel-evidence/keyboard-focus/live-input` in the checkout and run
`ChromePasskeyPanelTests.testRealWindowServerOwnershipAndAppSwitchNeverRevealDesktop`. The test writes
ready phases initial, tab-return, app-return, panel-clicked. Type a, b, c, x respectively, then create advance after each input. The ordinary test run
does not wait for external input. All text and fields are public fixtures.

The real LAAuthenticationView attaches with a nonzero frame and the exact
request-owned LAContext while the panel is visible and not key. Its attachment
starts the authorization callback without a click. Password fallback also stays
non-key. No key requirement was added or bypassed in the authentication path.
The VM has no enrolled Touch ID sensor: actual hardware evaluation remains
unverified. This is native attachment/authorization-entry evidence, not a claim
of successful biometric authentication.

### Results

- Focused: 37 passed, 0 failed, 0 skipped. All 8 ChromePasskeyPanelTests,
  all 3 ChromeActivationTests, all 25 DesktopUnlockTests and the SDK WebAuthn
  roundtrip.
- Direct GUI typing probe: 1 passed, 0 failed, 0 skipped.
- Full Mac: 357 cases; 349 passed, 5 failed cases, 3 skipped.
  All new focus tests and all DesktopUnlockTests passed.
- Chrome/Safari extension suite: 142 passed, 0 failed, 0 skipped.
  Assertions cover passive/conditional focus denial, initial explicit focus
  permission and the absence of focus permission on state updates.

Four full-plan failures are the accepted ad-hoc signing limits:
- MacSDKTests.testMacProtectedKeychainRoundTrip: protected Keychain -34018.
- MacSharedStorageTests.testLegacyKeychainMigrationAndDeletionWithPublicFixture:
  protected Keychain -34018 and dependent fixture assertions.
- SecurityRegressionTests.testProtectedKeychainUpdateRetainsSingleItem:
  protected Keychain -34018.
- MacSessionBridgeTests.testSignedSandboxSocketAuthenticatesBothEndpoints:
  ad-hoc signature rejected as untrusted.

The fifth failed case is the known
ChromeActivationTests.testIndependentBrowserKeepsDesktopBehindOrHidden flake.
Only its session-unlocked assertions at lines 113 and 129 failed, for visible
and app-hidden. Both exact variants were reproduced on a clean, unmodified 1bafdc8 checkout under the same unsigned/ad-hoc setup. The current
focused run passes this case. No new keyboard focus, desktop authentication,
window ordering or hidden-desktop visibility assertion failed. The underlying
legacy session/activation ordering remains unresolved; the full run is not green.

The 3 skips require installed Chrome, installed Conn or its signed development
runtime. Earlier rebase proof remains available: exact-main full plan 349 cases,
342 passed, the same 4 signing failures, 3 skipped; main activation repetition
3/5 passed, versus 4/5 on f6aceb4.

### Execution

Builds used `-parallel-testing-enabled NO` and `CODE_SIGNING_ALLOWED=NO`; the
unsigned app was ad-hoc signed for test hosting. Extension command:
`node --test --test-timeout=5000 Tests/Chrome/*.test.mjs Tests/Safari/*.test.mjs`.
No production account data was used. Real Chrome/live-site and physical Touch ID
acceptance remain unverified in this VM.

## Addendum (2026-11-11): passive offers now take focus

The rule above, that conditional and no-gesture offers do not take keyboard focus,
no longer holds. Since build 127 the native panel takes focus for every passkey
request, passive offers too, by design (see note 62, "one native panel at
Chrome's top right that takes focus"). Because a page could loop offer and withdraw
messages and pull focus each time, note 61 adds a guard: one passive panel at a
time per document, and a back-off of 2, 4, 8, 16, then 30 seconds after a withdraw
or dismiss. A real click is never limited. The text above is kept as the record of
the 2026-11-01 behaviour.
