# Inline unlock continuation

A Chrome native request previously returned without replying when the shared
Vault session was busy. It now observes the busy state and continues the same
request when that operation ends. If it joined an existing unlock, it reuses the
result; a failed shared unlock shows password fallback without another biometric
attempt. Duplicate calls on the same controller cannot start another unlock.

A successful request-owned unlock refreshes the idle clock before sending
suggestions. The idle check also excludes an unlock still in progress. Metadata
does not promote the provisional unlock: cancelling or disconnecting before a
credential is used still locks it. Existing unlocked sessions retain their idle
clock during metadata reads. Navigation, document checks and explicit selection
remain unchanged.

The shared Chrome/Safari picker marks Unlock pending until a native reply. A
second click cannot send a second unlock while waiting. Suggestions replace the
locked state directly and remain selectable without another Unlock click.

Public fixtures cover busy locked and already-unlocked sessions, one unlock
invocation, automatic suggestion delivery, activity recording and cancellation
revocation. Picker fixtures cover duplicate clicks and selection immediately
after the suggestions reply. This does not prove the reported physical Touch ID sequence; real Chrome/Touch ID acceptance remains necessary after installation.

Follow-up: a locked picker retained its original two-minute expiry after the user
clicked Unlock. That old deadline could close the native port during Touch ID,
revoking the provisional unlock. Explicit Unlock now renews the bounded picker
lifetime. Passive loads do not renew it. A controlled-timer regression failed
before the fix, and checks that suggestions arrive on the same native request and
that the renewed timeout still closes it. Chrome extension version is 0.24.4;
Mac build 104 includes the native continuation and idle-clock changes.
