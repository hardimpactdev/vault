# Passkey destination and assertion review — build 92

Reported on 2026-10-14, on Mac in Chrome. No real vault, account, credential,
Vaultwarden endpoint or device was read or changed during this work.

## Findings

1. **Registration default could create an unnecessary login.** At baseline
   `baa2ea7`, `Shared/PasskeySaveView.swift:28` forced exact-host matching, and
   lines 77–78 selected a destination only for one exact username match. A saved
   email and GitHub's passkey username need not be equal. Default/domain URIs such
   as `https://www.github.com/login` were also excluded for RP `github.com`.
   All three providers used this same control: Chrome's native window, native Mac
   AutoFill and iOS AutoFill. Existing entries were behind a second picker, with
   New login selected in these cases. No provider-specific bypass was found.
2. **The old save replaced a key instead of appending.** Baseline
   `Shared/PasskeyRegistration.swift:107` assigned the generated single-credential
   array over the old array. Replacement required confirmation, but could remove
   a private key which the website still recognized. Multi-passkey destinations
   were excluded. Build 92 removes replacement from registration entirely.
3. **Duplicate logins do not inherently invalidate signatures.** The assertion
   reader already scanned all entries and isolated each credential into its own
   SDK candidate. RP IDs and allowCredentials are checked before signing and the
   returned ID/handle are checked again. Assertion never creates a login; its
   save callback throws. Independent verification with registration public keys
   passes for native and Chrome assertions, including duplicate login entries
   and two credentials in one login. No ES256, RP hash, flags, counter, client data or user-handle defect was reproduced. The originally reported sign-in rejection remains unexplained without a fresh ceremony.
4. **Picker defects could hide or mislabel credentials.** Mac native and Chrome
   pickers displayed the password username, which can differ from the passkey
   username. A malformed sibling stopped assertion parsing of the rest of that
   entry. Chrome's conditional notice truncated after 20 credentials. These are
   fixed. There is no evidence that any of them caused this specific rejection.
5. **Deleted passkeys cannot authenticate until restored.** `Shared/VaultAPI.swift` sends PUT `/api/ciphers/<id>/delete`,
   the soft-delete endpoint; the cipher remains on the server until its retention
   policy expires. PUT `/restore` sends no replacement cipher or credential data.
   The encrypted fido2Credentials array remains intact. Vault excludes deleted
   entries from assertion and registration candidates. Vault has no automatic
   Trash purge or permanent-cipher-delete path. Server retention is outside the
   app and was not inspected or changed.

## Changes and security boundaries

- Destination matching uses `DomainMatcher` with the same HTTPS, public/private
  suffix and explicit URI-match rules as password AutoFill. The best username
  match is preferred; otherwise the first matching login is selected, even when
  usernames differ. All matching logins and Save as new login are visible.
  Broader destination matching never broadens the exact RP check for assertions.
- Registration appends the new SDK-encrypted credential to the original encrypted
  array under the unchanged item key. Every old credential, unknown property,
  password, OTP, note, URI, attachment and other cipher field is retained.
  There is no new storage format, migration, automatic merge or deletion.
- Exclusions still apply across all active/archived credentials. Fresh sync,
  revision checks, a preflight GET, lastKnownRevisionDate, encrypted response
  comparison, recovery marker and cache persistence all precede completion.
  A malformed credential fails registration closed because exclusions cannot be
  checked. It does not hide other valid credentials during assertion.
- Native Mac completion now also checks that the controller still owns the same
  session. Chrome still requires fresh device-owner verification for each ceremony.
  Its origin/RP validation and document binding remain unchanged.
- Nonzero legacy counters, organization passkeys, reprompt items, archived items,
  PRF and largeBlob remain unsupported. Zero counters are valid for synced keys;
  the SDK produces the authenticator data and signatures. The 64 KiB browser frame
  bound remains enforced; an oversized conditional list fails instead of truncating.

## Verification

Public SDK fixtures and fake requests cover GitHub RP matching against root/www/
login URLs, multiple destinations, differing usernames, append-not-replace,
unchanged encrypted credentials and unrelated fields, duplicate entries,
allowCredentials, wrong RP and user-handle boundaries, malformed siblings,
website exclusions, stale revisions, lost responses, lock and persistence failure.
A mocked delete/restore round trip preserves fido2Credentials and the restored key
signs. Separate CryptoKit checks use the public key returned at registration to
verify the DER ES256 signature over authenticatorData || clientDataHash. They check
RP hash, UP/UV, BE/BS, zero counter, credential ID, handle, web origin/type/challenge,
and reject a changed client-data hash.

The known Apple suggestion-store simulator XPC hang remains excluded. No physical
AutoFill conclusion follows from that exclusion.

No live webauthn.io or GitHub ceremony was run. The demo app deliberately has no
account-backed SDK session or browser bridge, and the installed native extensions
have no fixture-backed end-to-end registration mode. Using their normal storage
would violate the real-data boundary. Tests cover the SDK, mocked persistence and
JavaScript transports separately; OS/browser handoff, Touch ID/Face ID, live server
persistence and cross-device acceptance still require a disposable account or explicit manual acceptance.

## Deferred: moving a passkey

An explicit Move passkey action is deferred: it needs SDK re-encryption under the
destination key, conflict checks on both items, verified persistence and recovery
before source removal. Copying the encrypted array between entries is unsafe.
Keeping two entries with passkeys is safe.
