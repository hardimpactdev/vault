# Constant slow watermark motion

The watermark moved fast for the whole Touch ID wait, so the authentication speed boost is removed entirely. The previous
fast flag covered LAContext's whole evaluation, including the finger wait. Apple
exposes no public finger-contact/scan-start event through LAAuthenticationView or
LAContext. No sensor event is inferred.

Desktop and access-request watermark renderers now accept only visibility. Motion
uses the same 14.0625 pt/s drift before, during and after authentication. The
140.625 pt/s branch and authentication input have been removed from the renderer.
Hidden/Reduce Motion still freezes the phase; resuming continues without a jump.
Geometry, opacity, glass and authentication behavior are unchanged.

No session/storage/authorization code changes. The real attached Apple control,
request-owned context, stored biometryCurrentSet ACL, same-context protected read,
SDK initialization, cancellation/deadline/stale-result checks remain unchanged.

The focused phase regression checks constant drift through state updates and
pause/resume. DEBUG-only native desktop/popup captures toggle actual request
evaluation notifications to demonstrate that evaluating and waiting remain slow,
then show finished/hidden and Reduce Motion frames. Their static fingerprint is
a layout fixture, not a sensor demonstration. Physical Touch ID, protected
Keychain acceptance and a real X click remain separate.
