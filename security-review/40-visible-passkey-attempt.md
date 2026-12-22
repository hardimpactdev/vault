# Visible passkey attempts — build 95

This build report is historical. [The current passkey rules](62-mac-host-and-passkey-flow.md)
require a native action even for one match.

Explicit Chrome passkey requests now open the content-sized window before unlock,
lookup and signing. An authenticated unlocked session needs no new Touch ID check.
A locked session shows its unlock flow, then automatically uses a sole matching key.
Multiple keys remain selectable. Looking for a matching passkey and Using your
passkey show progress in the same window. The bottom-left Use another provider
link remains available while locked, busy, empty or failed. It cancels the pending
Vault operation and returns fallback to the original browser WebAuthn request.

SDK signing/lookup errors retain the request and its available identity choices.
Retry clears the old error; Cancel and another-provider fallback remain available.
Errors use the shared grouped notice. Local native assertions show progress while
signing. Native Apple sheet dismissal still belongs to AuthenticationServices.
Passive Chrome conditional requests retain their existing notice/click behavior.

A site checks the signature only after the WebAuthn promise resolves. No standard
callback reports its server acceptance to the provider. The window closes after
successful browser handoff, not proven website acceptance. It cannot display a
GitHub server rejection or restart an already-settled WebAuthn promise. No URL or
authentication-traffic heuristics are introduced. This is a remaining platform
limit, separate from Vault's own recoverable failures.

The public SDK bridge fixture covers a signed automatic sole-key assertion, then
an assertion constrained to a different allowed credential. Failure must keep the
request and identity choices open; selecting another provider emits fallback.
Light/dark demo captures cover unlock, lookup, signing, selection and failure.
No real vault data or account is used for automated tests.
