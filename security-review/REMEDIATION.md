# Security review disposition — 2026-10-11

This is a remediation record, not a security sign-off. The original numbered
findings are preserved. Fixes use the official SDK and existing OS APIs; no custom
cryptography was added. Personal vault contents were not used in regression tests.

| Finding | Decision and resulting behavior |
| --- | --- |
| 01 | **Hardened.** Every local and forwarded signature needs separate approval. Neither unlock nor listing keys grants permission to sign. Vault checks the peer audit token and code signature. Process ancestry provides display hints only. |
| 02 | **Hardened.** Chrome checks card gestures, geometry and IntersectionObserver v2 visibility. Safari lacks that signal and rejects inline card offers and fills on every platform. Its login picker still has the overlay limitation in [58](58-picker-hardening.md). |
| 03 | **Fixed.** Vaultwarden numeric-string, numeric, and Providers2 challenges are accepted. Booleans, fractions, malformed and out-of-range provider IDs are rejected. Tested through an HTTP 400 response. |
| 04 | **Not reproduced.** The signed sandbox resolves the bridge path inside `~/Library/Containers/com.nckrtl.vault.mac/Data/.vault-bridge/s`. The review inferred a host path from source without running the sandboxed app. Signed endpoint authentication tests pass. No socket relocation was needed. |
| 05 | **Fixed.** Native matching and save requests reject HTTP. A bare Apple domain identifier means HTTPS; explicit HTTP never matches an HTTPS login. |
| 06 | **Fixed while retaining requested automatic OTP.** Recent selection includes a canonical HTTPS origin (including nondefault port), ID, and five-minute expiry. Another origin, expired hint, or legacy origin-less hint cannot auto-select. Candidates are still revalidated after unlock. |
| 07 | **Off by default.** Opt in under **Settings → Privacy → Load website icons**. Each request sends a hostname to the configured vault server. Turning the switch off stops new requests and clears the app's icon cache. |
| 08 | **Hardened.** The relay checks the parent audit token, signature, team and running app. Release accepts only production Conn. Access starts off. The signed client can request metadata after opt-in. See [62](62-mac-host-and-passkey-flow.md) for remaining same-user risks. |
| 09 | **Valid limitation; proposed endpoint unsupported.** Current Vaultwarden identity routes have no `/identity/connect/revoke`. `/accounts/security-stamp` requires account authorization and deauthorizes all devices. Vault does not silently perform that broader action or invent a revoke endpoint. README now states that sign-out is local and cannot invalidate a previously copied refresh token. |
| 10 | **Fixed.** RP IDs must be valid non-public-suffix ancestors in the same registrable domain. Tests reject `com`, `co.uk`, and `github.io`; valid `example.com` and `login.example.com` RPs remain accepted. The SDK also verifies the RP. |
| 11 | **Updated 2026-12-16.** Closing a Chrome request cancels pending authentication. After a successful biometric key read or master password verification, decryption can finish under the desktop lock policy. Lock and revocation still take precedence. Each release still requires a current grant and an unchanged reviewed item. Passkey sign-in requires a native choice or the ceremony's own unlock, with fresh verification when required. Passive conditional mediation cannot start an unlock. Safari retains its [separate provisional unlock policy](62-mac-host-and-passkey-flow.md). |
| 12 | **Fixed.** Compact inline suggestions offer exact-host matches only. Related-domain entries remain in the native picker where they are identified separately. Automatic password-save matching uses the same exact-host restriction; explicit manual selection remains available. **Update 2026-11-10 ([58](58-picker-hardening.md)):** this was true for Chrome only; Safari's inline list still offered related-domain logins. Safari now lists exact hosts only. Host match also compares the port (missing means 443). |
| 13 | **Fixed.** Vault refuses explicit GET forms and unsafe submitter overrides before filling. Missing or invalid methods default to GET. The [submit guard](58-picker-hardening.md#low--forms-with-no-method) cancels effective GET and unsafe POST navigation carrying a filled password, code or card value. Fields stay populated so site handlers can read them. React's exact inert action sentinels remain supported. |
| 14 | **Fixed.** Automatic password continuation checks visible editable account inputs too. A missing or conflicting visible account requires explicit selection. **Update 2026-12-28:** hidden account inputs and displayed account text count too. See [71](71-step2-automatic-password.md). |
| 15 | **Partially addressed; trust boundary documented.** Mac AutoFill now uses the login/record-limited reader like iOS. README's blanket network-free claim was stale and is corrected. Save/create flows still use shared refresh credentials and may fetch a full encrypted sync for duplicate/revision checks. Moving these writes to the main app requires a separate cross-process workflow; it was not represented as fixed. |
| 16 | **Fixed.** Icon and attachment downloads use bounded URLSession delegate chunks instead of per-byte async iteration. Limits apply to declared length and accumulated chunks; cancellation is tested. |
| 17 | **Fixed.** Native reads use the same 64 KiB framing limit as writes. Exact-limit and oversized/truncated cases are tested. |
| 18 | **Fixed with explicit compatibility limits.** PBKDF2 requires at least 100,000 iterations. Argon2id requires at least two iterations and 16 MiB. Existing upper bounds remain to protect client resources; the 256 MiB limit is reported as a client limit, not a cryptographic standard. No lower setting is silently substituted. |
| 19 | **Fixed.** After a successful legacy Keychain copy, the old group item is deleted. The signed test checks absence immediately after migration, before explicit cleanup. |
| 20 | **Already covered for normal quit.** `applicationWillTerminate` calls coordinator lock, which clears only Vault-owned clipboard contents. The review overlooked that path. Forced termination/crash cannot execute cleanup; macOS does not offer an app-independent guaranteed clipboard expiry here. |
| 21 | **Retention reduced.** Session/UI SSH state contains ID/name only. Decrypted private keys exist briefly for SDK-to-Rust-agent loading and are not retained as session Strings. Temporary encoded Data is reset. Swift/SDK String copies are not guaranteed zeroized. Cancellation guards prevent an old load task from clearing a newer agent load. |
| 22 | **Fixed for sync parsing.** SyncResponse decoding runs detached. Network sync is capped at 64 MiB; other JSON API responses at 4 MiB. Account identity checks reuse the unlocked account ID instead of decoding the cached sync again on the main actor. Some local JSON merge/encode work during edits remains on the main actor. **Update 2026-11-10 ([59](59-sync-integrity.md)):** sync decodes are detached again everywhere: Trash, folder deletion, shared saves and the old-cipher map now use the same detached helper. Some full-sync parsing outside these decodes still runs on the main actor. |
| 23 | **Fixed.** Keychain replacement uses SecItemUpdate, adding only when not found. There is no delete-before-add gap. Repeated protected-Keychain update and migration tests pass. Live biometric ACL replacement is not simulated by the nonbiometric round-trip test. |
| 24 | **Fixed.** Mac sends desktop/Mac device identity; iOS sends mobile/iOS. User-Agent identifies Vault with its actual version. The Bitwarden compatibility-version header remains `2026.6.0` for server feature negotiation; it is not Vault's product version. |
| 25 | **Improved.** Locked picker polling backs off through 2, 5, 15, and 30 seconds. Closing it cancels polling. A persistent authenticated notification channel remains a possible later optimization. |
| 26 | **Limitation documented; suggested change rejected.** Assigning an empty local copy does not release the original Swift String argument or promise zeroization. Master passwords stay transient and are not persisted/logged. A fake clearing assignment would misrepresent the memory guarantee. |
| 27 | **Fixed for interrupted writes.** A metadata-only durable marker is written before a server mutation and cleared only after verified encrypted-cache persistence. Lock/cancel cannot return success. The next unlock requires authenticated sync while the marker exists; offline recovery refuses stale release. File leases serialize app/extension writes and reconciliation. Tests hold a submitted save, lock, deliver the response, and verify no success/cache release; offline reopen remains locked. Server-side atomicity after a lost connection is not promised. **Update 2026-11-10 ([59](59-sync-integrity.md)):** the review flags now follow the marker on every unlock and guarded entry point, also when another process (the AutoFill extension) cleared it first. A still-blocked save shows an error. |
| 28 | **Fixed.** Chrome requires native presence. The SDK reports verification only for a ceremony-specific unlock or authentication. Required verification fails closed. Mac AutoFill requires interaction. See [62](62-mac-host-and-passkey-flow.md). |
| 29 | **Partly accepted 2026-12-30.** Built-in Conn no longer needs a native approval for each username, password, database password or one-time code while Vault is unlocked, so it can request an entry again. The opt-in, live signature, capability, exact site, entry and session checks remain. A release still does not extend the idle timer. See [2026-12-30-trusted-conn-direct-release.md](2026-12-30-trusted-conn-direct-release.md). |
| 30 | **Accepted user-requested metadata.** Ranking retains up to 100 HTTPS hostnames and opaque item IDs in the App Group across ordinary locks. Sign-out and confirmed remote revocation clear the rankings. |
| 31 | **Fixed in XcodeGen.** Mac AutoFill Release enables hardened runtime and disables injected debugger entitlements. The signed Release main app and appex show `runtime`; the appex has no `get-task-allow`. |

## Review fixes (2026-11-10)

The 2026-11-10 review (V1–V19 and Lows) was fixed in five slices, recorded in
notes 58–62. Findings without an earlier number:

| Finding | Result |
| --- | --- |
| V1 | **Hardened in Vault.** See row 08 for production identity and row 29 for the per-request check. Conn’s own Electron configuration is outside Vault. |
| V2 | **Hardened.** See row 02 and [58](58-picker-hardening.md). |
| V3 | **Fixed.** Safari lists exact hosts only. See row 12 and [58](58-picker-hardening.md). |
| V4 | **Fixed.** Requests that wake the Chrome worker wait for the website-access check instead of being dropped. Proved by Node tests; not reproduced live. [61](61-extension-reliability.md). |
| V5 | **Superseded by H5.** The Safari broker reads only logins on iPhone and iPad and rejects inline cards on every platform. |
| V6 | **Fixed.** See row 01 and [62](62-mac-host-and-passkey-flow.md). |
| V7 | **Fixed.** See row 29 and [62](62-mac-host-and-passkey-flow.md). |
| V8 | **Fixed.** See row 11 and [62](62-mac-host-and-passkey-flow.md). |
| V9 | **Fixed.** A re-wrapped user key keeps the offline queue after an SDK decrypt proof; a rotated key keeps it unreadable with Discard. [59](59-sync-integrity.md). |
| V10 | **Fixed.** See row 27 and [59](59-sync-integrity.md). |
| V11 | **Fixed.** A deleted folder marks only that change as a conflict. [59](59-sync-integrity.md). |
| V12 | **Fixed.** Online saves merge into a newer cache file from another process. [59](59-sync-integrity.md). |
| V13 | **Fixed.** TablePlus direct connections to public hosts require TLS. [59](59-sync-integrity.md). |
| V14–V17, V19 | **Fixed (UI).** New login sheet, Database on iPhone, typed tags, visible Mac filter, iOS AutoFill on DesignKit. [60](60-ui-review.md). |
| V18 | **Fixed.** Visible focus ring in light mode. [58](58-picker-hardening.md). |
| Page click as passkey gesture | **Fixed.** A trusted page click can start one save and one passkey request. Only the native interaction can authorize signing. [61](61-extension-reliability.md). |
| Passive offer loops | **Guarded.** One passive panel per document, with back-off. Corrects note 52 (addendum). [61](61-extension-reliability.md). |
| Low items | Port in Host match, hidden card fields, class-name code hints, card grouping, Safari account capture, stuck requests, uncertain changes to conflict review, unlock owner, log privacy, bounded upload reply. [58](58-picker-hardening.md), [59](59-sync-integrity.md), [61](61-extension-reliability.md), [62](62-mac-host-and-passkey-flow.md). |

## Public release decisions, 2026-12-12

These replace the November choices for unlocked passkeys, inline Safari cards
and unconfirmed Conn access.

| Finding | Current control | Regression coverage |
| --- | --- | --- |
| H3 | A page gesture cannot sign. Required verification and all Conn passkeys need fresh authentication. Preferred and discouraged requests report the actual result. | ChromePasskeyCeremonyTests, MacSDKTests, PasskeyUpdateTests, ConnPasskeyCeremonyTests |
| H5 | Safari cannot offer or release cards, even through a stale picker. | Safari background tests, SafariBrokerTests |
| M3 | Chrome names the recipient and fills one HTTPS origin, including its port. | [64](64-card-fill-in-provider-frames.md), worker and picker tests |
| M4 | Conn starts off. Release excludes the dev identity and temporary sandbox exceptions. Since 2026-12-30 an unlocked Vault releases to built-in Conn without a prompt for each secret ([note](2026-12-30-trusted-conn-direct-release.md)). Other apps still need approval. | ChromeProtocolTests, MacSessionBridgeTests, ConnectedAppsXPCTests, test-hardening.py, check-release.py |

### Fresh Review #3

| Finding | Current control | Regression coverage |
| --- | --- | --- |
| M1 | Remote website icons are off by default. The shared cache and the network API require opt-in. | WebsiteIconCacheTests |
| L1 | Confirmed revocation clears website rankings and recent selections. The app removes Apple suggestions asynchronously. An App Group marker survives failure and cache deletion so the next launch, activation or unlock can retry. Pending edits stay encrypted on disk. | SyncTests, NotificationTests |
| L2 | Release checks bind each executable to its expected identifier and require its App Group, Keychain groups, AutoFill and sandbox entitlements where applicable. Only the standalone Chrome bridge runs unsandboxed on Mac. It still requires Hardened Runtime and cannot hold vault entitlements. | test-hardening.py, test-app-groups.py |

### Review #4 and Connected apps

- **LOW-01.** Both AutoFill providers purge stale selections on initialization,
  activation and read. Five minutes is the eligibility limit. A dormant provider
  can retain the record until it next runs. `RecentPasswordSelectionTests`
  covers expiry, clock rollback and invalidation by the shared epoch.
- **04, 08, 29 and M4.** The [sandbox socket](04-browser-socket-is-outside-the-sandbox.md)
  binds each authenticated peer to one protocol. The desktop repeats capability
  and generation checks. Conn retains its compiled browser privileges and
  one-field requests, [without a prompt for each](2026-12-30-trusted-conn-direct-release.md).
  See [the Mac host review](62-mac-host-and-passkey-flow.md).
- **Phase 3B.** [Pairing](../CONNECTED_APPS.md) requires a user-opened window,
  a verified XPC sender, a live same-user audit token and fresh user verification.
  Production clients require Hardened Runtime. Only a native server may omit
  the regular-app check. Account replacement, sign-out and remote revocation
  clear paired grants. Standard and server clients have picker access only.
  One consent covers one selected item, field set, revision, grant and call.
  A server link grants no access itself. Expiry, throttling and cooldowns
  bound prompts. History excludes client text and item data.
- **History.** `AccessHistoryTests`, `ConnectedAppsTests` and `MacSessionBridgeTests`
  cover legacy records, privacy, protocol injection, stale grants, release
  outcomes and already-unlocked Chrome and Safari fills.

Physical biometric checks, live websites and installed extensions still need
acceptance. The earlier validation results below describe their original builds.

## Validation

- Mac: 56 tests passed, including public-fixture SDK round trips, signed socket/parent
  identity checks, protected Keychain updates/migration, SSH permissions, and 11 new
  security regressions.
- iPhone 16 / iOS 27 simulator: 52 tests passed. The existing hanging Apple code-index
  round-trip test remains excluded; these results do not establish live index cleanup.
- Chrome: 66 tests passed, including form-method rejection, editable-account mismatch,
  same-origin username/password/OTP continuation, synthetic-submit rejection, and
  hidden-picker refusal before native unlock/selection.
- Real browser DOM: visible picker passes; the host's shadow root is closed and the
  page cannot query the iframe/token. Opacity, size, position, transform, and clip-path
  attacks each fail validation and remove the picker. The local fixture used a mock
  extension transport and public values; this is not a full installed-extension test.
- Signed Mac Release **0.23.0 (57)**: signature verification passed; bridge ping returned ready.

