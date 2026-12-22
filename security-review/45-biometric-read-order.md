# SSH biometric read order — 2026-10-31

A physical-host investigation found canEvaluatePolicy succeeding, followed by
an attributes-only Keychain probe returning LA -1004 (interaction required). That
probe ran before the intended embedded evaluation and caused password fallback.
This is a read-order defect, not evidence that Touch ID hardware is unavailable.
The cleanup failProcessedEvent -1007 is not established as the cause. This slice
uses no real account or protected host item, and does not reset enrollment.

## Public API contract

Apple's [LAAuthenticationView documentation](https://developer.apple.com/documentation/localauthenticationembeddedui/laauthenticationview)
instructs attaching an LAContext, then calling evaluatePolicy when the view
appears. Its sample allows Watch; Vault deliberately selects only
.deviceOwnerAuthenticationWithBiometrics. The
[kSecUseAuthenticationContext contract](https://developer.apple.com/documentation/security/ksecuseauthenticationcontext)
permits a previously authenticated context to satisfy an item's authentication.
The SDK's public LAContext.h documents interactionNotAllowed as preventing UI on
Keychain queries, returning errSecInteractionNotAllowed instead.

No documented guarantee was found that retrieving an item's actual ACL metadata
can be done without authentication. The former preflight is removed, not replaced
by a freshly constructed ACL. The attached request context evaluates biometrics,
then the protected data query reuses that exact context with interactionNotAllowed
set. Its previous configuration is restored on exit. A second Keychain prompt is
forbidden: if the credential is insufficient, the read fails closed.

The stored .biometryCurrentSet item remains authoritative. Apple's
[biometryCurrentSet documentation](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset)
specifies invalidation after enrollment changes. No ACL override, item replacement,
userPresence, login-password, Watch fallback, or device-unlock grace period is
added. Only a successful protected read followed by SDK key initialization can
unlock the session. Existing service/groups/accessibility and legacy migration
remain unchanged. Ordinary non-request reads retain their Keychain-driven flow.
Request deadline, cancellation, generation and late-publication gates are unchanged.

## Requester artwork and its limit

A CLI outside an app bundle remains a CLI for identity and approval. Only the
known per-user .t3/headless/runtime/versions/t3-<version>-darwin-<arch>/t3 layout
can borrow installed com.t3tools.t3code artwork. Local T3 source confirms its
archive naming and desktop bundle ID; a host investigation established the headless namespace. This is display attribution, not vendor signature validation.
Arbitrary short names, executables elsewhere, other users, malformed paths and
missing apps and non-app URLs do not match. Path-hidden requests retain their original
name-based identity; the desktop bundle ID is never used as their approval key.

The original exploratory public SecCode guest lookup was tested against an
independently launched, ad-hoc-signed harmless VM fixture (60-second C sleep
process). Its proc_pidpath matched, but SecCodeCopyGuestWithAttributes returned
100001 in the first runs, decoded by security error as UNIX[Operation not permitted].
The last independent-process capture returned guest/static/info=0 and a matching
code path. proc_pidpath also matched in every run. The mixed guest results do not
demonstrate recovery of a hidden path. The unproven production fallback remains
removed; only a Debug opt-in status diagnostic remains for reproducible evidence.
It prints neither paths nor signing dictionaries/hashes.

If the actual executable path is hidden, the terminal tile remains. Host path
availability has not been established by this VM fixture. No headless host icon
fix is claimed without that acceptance. A readable known path may use the exact
NSWorkspace bundle-ID lookup, without another sandbox-sensitive Info.plist read.
No privileges, entitlements, process identity or approval keys change.

## Verification boundary

Injected Keychain fixtures reject the old noninteractive metadata query, verify
biometric-policy/evaluation/read order, exact context, forbidden second UI, no read
after denied evaluation, and no unlock after stored-item rejection despite fresh
biometric-policy success. Missing/invalidated/auth-denied item statuses remain
failures. These are Security-boundary fixtures, not physical enrollment tests.
The existing cancellation, late result, native Escape/close and password retry
regressions still run. Icon tests have negative controls and assert unchanged
identity, and refuse artwork for hidden paths.

Final public icon captures use T3's public icon.icns, copied from its installed app into the VM. A Debug demo-only image supplies that artwork;
production still resolves the registered installed app. No icon binary or
production override is committed. The icon copy lives in a uniquely owned sandbox
temporary directory and is removed after capture. Initial synthetic bundle
captures retain the OS unavailable-app badge and are not the accepted artwork
capture. Final PNGs were inspected in both appearances. Neither proves host executable-path/Launch Services lookup. The
fingerprint is the same Debug-only static layout fixture; production keeps Apple's
real bound view. Native glass, X, Escape, layout and watermark are unchanged.

Physical disposable-item acceptance remains required: embedded Touch ID and actual
protected read, no second prompt, enrollment invalidation, cancellation/deadline/
lock/sleep, and native focus/accessibility. No biometric hashes are inspected or
logged.
