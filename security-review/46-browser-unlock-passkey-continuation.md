# Browser unlock and passkey continuation — 2026-10-31

The public reproduction distinguishes two coordination failures from hardware
acceptance. An explicit WebAuthn get without a recent gesture in its current
document immediately fell back in browser-content.js, before native lookup.
Navigation/asynchronous sign-in can produce exactly that condition. Separately,
a locked passive passkey-list reply closed the background offer and forgot the
still-pending page request. Unlocking elsewhere did not requery it. Reloading
created a new offer. Three cross-world regressions fail on ce8aa70 and pass with
this slice. This is fixture evidence for those code paths, not proof of the
precise ceremony on a real site or of the site's later server decision.

## Native browser authentication

Explicit browser unlocks reuse AccessRequestPanel, SSHApproval's bounded request
model and VaultUnlockRequest. The title is Unlock Vault for the real requester,
with browser artwork and host details. The existing contour watermark, native
glass circle and capsule, password retry, Enter, X/refocus, Escape clear/cancel
and Close behavior are shared. Passkeys keep Use another provider while locked.
An unlocked explicit sole-key ceremony retains its direct SDK path.

The real Apple view attaches the request's context before evaluation. Production
calls VaultSession.unlock with that request: ce8aa70's biometrics-only policy,
same-context protected Keychain read with interaction disabled, stored
biometryCurrentSet authority and SDK initialization remain necessary. No new
context or system-prompt fallback is introduced for browser unlock. The old form
remains for the separate Conn flow and account-not-set-up explanation.

The panel has a 55-second authentication deadline within the existing 115-second
native request deadline. Socket EOF, close, fallback, timeout, session lock,
sleep/shutdown and stale completion retain the independent validity gate. A
cancelled request cannot commit an SDK completion. Busy/shared unlocks are joined
without a second biometric prompt. Cancellation revokes only a request-owned
unlock. No SSH approval scope changes occur; SSH teardown now closes the shared
panel only if it owns that panel, so disabling SSH cannot close a browser request.

## Browser coordination and trust boundary

Create/save and direct unlock retain their trusted-interaction gates. A get
without a fresh document gesture now completes the existing ready/start handshake
and starts only a nonprompting passkey-list. The protected extension notice offers
Unlock Vault while locked, without account names or credential IDs. A trusted
notice click can start the ordinary explicit passkey-get and its native panel.
When unlocked, passive matches still require selection in the notice. A genuine
empty match or unavailable bridge falls back to Chrome; the handshake timeout is
unchanged. No timers were lengthened and no page reload is used for recovery.

A locked native list writes locked and registers a MainActor observation of the
shared session before yielding. The same request lists afresh after unlock,
without polling, prompting or replaying a signature/save. The list remains bounded
by native/worker deadlines and disconnect. Session authorization is captured before
SDK lookup and checked afterward, including generation, so a lock/reunlock cannot
release stale metadata. An empty suggestions frame is sent before ordinary EOF.

Background response revisions prevent older locked/document validations from
overwriting newer suggestions. Port identity, exact origin/URL/document,
active-tab, rpId, challenge, allowCredentials, cancellation, timeout and SDK
permission checks remain. Page code receives no locked metadata. Browser errors,
public keys and response data are not logged or persisted by the added code.

An explicit ceremony withdraws an older conditional notice. A no-gesture explicit
get also replaces a conditional offer in the same document. Neither can deliver a
ghost result for the other request. Conditional mediation keeps its original
Chrome request; dismiss/provider actions leave it running. Successful trusted
Vault selection ends that conditional request as before. If Chrome completes it
first, withdrawal revokes the offer and late results are ignored. Explicit Use
another provider closes the native connection before asking the main world to
invoke the original provider once. No already-settled request is reclaimed.

## Verification and acceptance

35 focused signed Mac tests pass, covering native attachment/request reuse,
biometric failure/password retry, close/fallback/deadline/lock and delayed success,
passive cancellation/deadline, real SDK locked-stream continuation and empty-frame
EOF. Existing SSH and session/storage regressions remain green. 135 Chrome/Safari
fixtures pass. New fixtures execute the actual background, isolated content and
main-world code, with controlled transport/document validation; separate notice
fixtures require real-script trusted click checks. This is not a full installed Chrome or physical Touch ID test.

Debug native layout captures use public Chrome app.icns from Google's distributed
app and the existing static touchid layout glyph. Production uses the installed
browser icon and Apple's real control. No artwork binary or override ships in
Release. An actual X-button click through accessibility automation remains unverified.

Chrome 0.24.5 is the one-time extension update. Reload the unpacked extension and
activate its content in a fresh test document when accepting that update. Then
exercise lock, explicit unlock and pending passkey recognition in that same
document without refreshing. Real Touch ID/protected-read/prompt suppression and relying-party
acceptance remain separate user checks. This slice performs no real account or protected host authentication.
