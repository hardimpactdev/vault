# SDK passkey release-gate fixture (2026-11-01)

## Cause and reproduction

The signed release failure at fb6eb6e was a timing-sensitive protocol fixture.
MacSDKTests.testBrowserSDKWebPasskeyRoundTrip already injects browserIsFrontmost,
but sent only revision 1 of the native panel state. Chrome's background.js sends
panel-state refreshes every 500 ms. Without them, the native panel's two-second
lease expires during a slow unlock/layout or while waiting for identity choice.

A clean, signed full-plan baseline at fb6eb6e passed: 357 cases, 3 skips, zero
failures. Its SDK roundtrip took 0.716 seconds, compared with 15.835 seconds in
the reported failing gate. The failure therefore does not occur on every run.

A diagnostic-only full-plan run added a 2200 ms wait before native-locked
selection and scenario/state logging. It reproduced the reported three SDK
assertion failures: timeout, cancelled instead of ok, and missing passkey.
At selection the panel had revision 1, current=false and visible=false.
No confirmation request was emitted. The retained message was:
"The Chrome tab is not active. Return to it and choose a passkey."
The test's explicit controller.finish() after its ten-second wait produced
cancelled; that response was cleanup, not spontaneous product cancellation.
The diagnostic run also hit the already known ChromeActivation app-hidden
session assertion flake. The original unmodified baseline passed that case.

## Fix and regression

The fixture now sends framed panel-state updates at Chrome's actual 500 ms
cadence. Updates and panel-confirm replies share one increasing revision counter.
The sender stops on completion or scope exit. The injected frontmost state, real
native non-key presentation, real SDK unlock/signature verification, and nonce
checks remain exercised. Expectations identify the scenario on failure.

The locked native scenario deliberately waits 2200 ms before choosing its sole
identity. It requires an updated revision, a current lease, the same window and
exactly one presentation, then verifies the real assertion signature. Existing
wrong-nonce rejection, signing-error fallback and lease-expiry tests remain.
The ten-second expectation timeout and every production guard are unchanged.
No product, extension, cryptographic, focus or authentication code changed.

## Validation and evidence

Focused SDK plus ChromePasskeyPanelTests: 9 passed, zero failures/skips.
Chrome/Safari suite: 142 passed, zero failures/skips.
Final full-plan repetitions and `Scripts/build-release.sh mac` ran on the committed fix.
No host build or installation was performed.

This validates public fixtures and the protocol timing boundary. Real Touch ID
and live Chrome/site acceptance are not claimed.

## Activation fixture ordering found during repetition

The corrected SDK case passed all four initial full-plan repetitions. Two plans
were entirely green; two hit ChromeActivation session-preservation assertions
(visible in run 3, app-hidden in run 4). These were retained as failed runs.

Temporary coordinator stack logging reproduced the race: after the fixture's
browser-session reset, NSApp.isActive was still true. The subsequent real
didResignActive notification reached MacContentView -> coordinator.deactivate
-> lock while the popup was already visible. The fixture had observed the
window server's foreground change before AppKit completed the same app switch.
The real app-switch lock was correct; the test seeded its new session too early.

ChromeActivationTests now waits for both the independent browser's foreground
ownership and !NSApp.isActive before seeding the session. No extra sleep, timeout
increase, lock-policy change or production hook is used. Five independent
focused runs passed after this change. Temporary logging was removed. An
intermediate experiment that also required positive Vault activation timed out under repeated test execution and was discarded.
Final full-plan repetitions and the release gate use the committed narrow fix.
