# Depth lock screen

The maintainer selected Depth for build 123. The production lock screen and Studio use the
same view: a fixed generic skeleton, radial frost, large native fingerprint,
and an underlined password field. There is no prompt card or watermark.
Studio has these plain states: touch-id, touch-id-waiting, password,
password-typed, error, unlocking and biometrics-unavailable. touch-id-waiting is
the fingerprint while a popup or a busy vault holds Touch ID back. Its
fingerprint and window controls are layout fixtures.
The production window retains native traffic lights and the real Apple control.

The native authentication host observes window presentation and retries readiness
when a control was attached while hidden. Existing context, revision, ownership
and current-request guards still enforce one attachment per live context.
The desktop consumer also uses the visibility/active start gate shared with the
passkey panel. Touch ID is the default: the password shows only when Touch ID
is impossible or picked in this presentation. A cancel or failure the user did
not choose restarts Touch ID on a fresh context; three fast failures in a row
fall back to the password. Unavailable biometrics open the password field and
retry only on a new presentation.

Regression tests cover hidden-then-shown native attachment without forced layout,
repeated visibility/layout without duplicate starts, manual lock, reopen, and
reactivation. These use public fixtures and intercept authorization; physical
Touch ID and the protected Keychain read still require hardware acceptance.
