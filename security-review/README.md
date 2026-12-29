# Vault security review

See [current controls and verification](REMEDIATION.md#public-release-decisions-2026-12-12).
The findings and build reports below record the behavior at the time of each review.

Reviewed the first-party client: Swift app and extensions, the Chrome extension, the Mac bridge, and `Native/SSHAgent`. Vendored Bitwarden SDK, Bitwarden SSH agent, and RustCrypto `ssh-key` were treated as dependencies. A finding there is filed only where this repo calls them badly or patches them.

This is not a sign-off. The tree is careful in a lot of places, and it is not safe to treat as done.

## Adding a note

Name a new note `YYYY-MM-DD-<slug>.md`: the date you write it and a short lowercase,
hyphenated slug, for example `2026-12-29-example-topic.md`. Put it in this folder.

- Do not take a number. The numbered series ended at 71.
- Do not add a row or link to this README. Each note stands alone, and the folder
  listing is the index, so concurrent pull requests do not edit the same file.
- If the note changes an earlier result, name that note in the new one. Edit
  [REMEDIATION.md](REMEDIATION.md) only when a control or finding listed there changes.
- In code comments and other docs, cite the full filename, not only the date.

Notes `01`–`71` and the older notes without a date keep their names, so existing links
and short citations such as `security-review/64` stay valid. The numbers have a gap (36)
and a duplicate (43); leave both. The tables below are an archive of the numbered
series, not a complete list of notes.

## Crypto boundary

First-party code does not hash master passwords, derive keys, encrypt ciphers, generate TOTP, or sign passkeys or SSH challenges. Those calls go to the official SDK or the official SSH agent.

- `Scripts/sdk-patches/web-client-data.patch` adds `ClientData::WebDefault` so the SDK builds and hashes `clientDataJSON`. It does not take a caller-supplied hash.
- `Scripts/sdk-patches/ssh-rsa-upstream.patch` fixes a vendored RSA construction that copied prime `p` into `q`. Signing stays in the agent.
- `Native/SSHAgent` parses PEM only to hand keys to that agent. It does not implement signing.

The gaps below are about who can ask for an unlocked secret, and about a few parsers and limits. They are not a second crypto implementation.

## What held

- Access tokens stay in memory. Refresh tokens and the biometric user key use the data-protection keychain, this device only, not synced. The biometric item requires `biometryCurrentSet`.
- The disk cache is the encrypted sync body plus wrapped account keys. Writes are atomic, backup-excluded, and marked complete file protection. Lock drops the client, token, items, and SSH key list.
- `VaultAPI` allows only `https` URLs with no userinfo, query, or fragment. Redirects are refused. Attachment URLs must be the same host and port. Server bodies are not shown in errors.
- Organization items use a throwaway SDK client. `viewPassword` must be true or the secrets are omitted. Reprompt items stay out of AutoFill.
- The browser socket checks the peer audit token, the Vault signature, and an equal code-directory hash. Chrome and Conn are split on the first frame. Database list responses omit the password.
- Chrome fill is top-frame `https` only. Frames, cross-origin form actions, and `javascript:` URLs are refused. Extension storage does not hold passwords, codes, or seeds. Picker text is set with `textContent`.

## Findings

| Severity | File | Issue |
| --- | --- | --- |
| High | [01](01-ssh-agent-signs-without-a-prompt.md) | SSH agent signs for any same-user process while unlocked |
| High | [02](02-chrome-inline-picker-is-clickjackable.md) | Inline picker is in the page DOM and can be clickjacked |
| High | [03](03-vaultwarden-2fa-challenge-is-not-recognized.md) | Vaultwarden 2FA challenge is parsed as a bad password |
| High | [04](04-browser-socket-is-outside-the-sandbox.md) | Chrome/Conn socket path is outside the App Sandbox |
| High | [11](11-page-script-can-unlock-the-mac-session.md) | A page script can raise Touch ID, and cancel does not lock |
| Medium | [05](05-http-pages-match-https-logins.md) | HTTP pages match HTTPS logins in native AutoFill |
| Medium | [06](06-automatic-totp-is-not-bound-to-the-origin.md) | Recent password fill silently submits a TOTP |
| Medium | [07](07-icon-requests-leak-decrypted-domains.md) | Icon URLs send decrypted hosts to the vault server |
| Medium | [08](08-conn-relay-trusts-a-pid.md) | Conn and Chrome relays authenticate the parent by PID |
| Medium | [09](09-sign-out-does-not-revoke-the-refresh-token.md) | Sign-out does not revoke the refresh token |
| Medium | [10](10-passkey-rp-id-check-ignores-the-public-suffix-list.md) | Passkey RP ID check ignores the public suffix list |
| Medium | [12](12-inline-rows-hide-related-domain-matches.md) | Inline rows hide related-domain matches |
| Medium | [15](15-autofill-extension-syncs-the-whole-vault.md) | AutoFill syncs the whole vault over the network |
| Medium | [16](16-downloads-are-read-one-byte-at-a-time.md) | Downloads are read one byte at a time |
| Medium | [17](17-native-messages-are-capped-at-16kb.md) | Native requests are capped at 16 KiB, not 64 KiB |
| Medium | [27](27-lock-during-save-leaves-a-stale-cache.md) | A lock during a save reports success and leaves the cache stale |
| Medium | [28](28-passkey-reports-user-verified-for-the-whole-unlock.md) | Chrome passkeys report user verification for the whole unlock |
| Medium | [29](29-conn-can-replay-a-database-password.md) | Conn can replay a database password and reset the idle lock |
| Low | [13](13-get-login-forms-still-receive-the-password.md) | GET login forms still receive the password |
| Low | [14](14-password-continuation-skips-editable-usernames.md) | Password continuation skips editable usernames |
| Low | [18](18-kdf-floor-is-one-iteration.md) | Prelogin accepts a one-iteration KDF |
| Low | [19](19-legacy-keychain-items-are-left-behind.md) | Keychain migration leaves the old items |
| Low | [20](20-mac-clipboard-survives-quit.md) | Mac clipboard clear dies with the process |
| Low | [21](21-ssh-private-keys-remain-swift-strings.md) | SSH private keys stay in Swift strings |
| Low | [22](22-sync-body-is-decoded-on-the-main-actor.md) | Sync JSON is decoded on the main actor |
| Low | [23](23-keychain-replace-is-not-atomic.md) | Keychain replace deletes before it adds |
| Low | [24](24-client-claims-to-be-the-official-ios-app.md) | Mac client identifies as official iOS |
| Low | [25](25-locked-picker-starts-a-process-every-two-seconds.md) | Locked picker starts a process every two seconds |
| Low | [30](30-login-preferences-keep-hosts-in-the-app-group.md) | Website login preferences keep hostnames after lock |
| Low | [31](31-mac-autofill-is-not-hardened.md) | Mac AutoFill is signed without the hardened runtime |
| Nit | [26](26-master-password-string-outlives-key-setup.md) | Master password string outlives key setup |

Counts: 5 high, 13 medium, 12 low, 1 nit.

## Review fixes (2026-11-10)

Fixes for the findings V1–V19 and the Lows of the 2026-11-10 review. Each note
says which earlier results it changes; [REMEDIATION.md](REMEDIATION.md) has the
updated rows.

| Note | Covers |
| --- | --- |
| [58](58-picker-hardening.md) | Inline picker against page overlays (V2), exact hosts in Safari (V3), focus ring (V18), port in Host match, method-less GET forms, hidden card fields |
| [59](59-sync-integrity.md) | Offline queue across a password or KDF change (V9), review flags (V10), deleted folders (V11), cache rebase (V12), TablePlus TLS (V13), sync Lows |
| [60](60-ui-review.md) | New login sheet (V14), Database on iPhone (V15), typed tags (V16), visible Mac filter (V17), iOS AutoFill on DesignKit (V19) |
| [61](61-extension-reliability.md) | First request after the Chrome worker sleeps (V4), Safari cards disabled on all platforms (H5 supersedes V5), page click starts a passkey request, stuck requests, passive offer back-off |
| [62](62-mac-host-and-passkey-flow.md) | Native passkey confirmation and fresh verification (H3), Conn opt-in and one-time approvals (M4, V1, V7), guessed SSH requester (V6), Safari unlock on the Mac (V8) |
| [63](63-lock-screen-activation-and-unlock-join.md) | Inactive lock-screen Touch ID suppression, Touch ID default across joined panels, lock-screen sensor hand-off for Chrome/SSH/Safari, uncommitted unlock revocation |
| [64](64-card-fill-in-provider-frames.md) | Card fill in payment provider frames (Stripe, Braintree, Adyen hosted fields) in Chrome: gesture in the frame, picker in the top frame, fill limited to the disclosed HTTPS origin (M3) |
| [65](65-conn-bridge-passkeys.md) | Conn passkeys require fresh verification for each request |
| [66](66-conn-login-icons.md) | Site icons in Conn's `list-login` reply: bounded PNG, exact-site matches only, cache-first with a 1.2 s wait, no server address to Conn |
| [67](67-ssh-grace.md) | SSH grace: one approval lets a verified client use one key for 60 s, forwarded signatures wait 5 s for a Cancel. Supersedes the per-signature approval in 44 and 56 |
| [68](68-inline-login-search.md) | Inline search across every exact-host login in Chrome and Safari: `query`, `totalCount`, Chrome `filter` frames, one-frame row budget |
| [69](69-live-picker-filter.md) | Live filter while typing, viewport-sized picker, and replacement of typed text only in the username field an inline pick was made for. Changes the settle rule in 58 |
| [70](70-step1-username.md) | Typed step-1 username kept in memory for one tab and exact origin for five minutes, step-2 password list narrowed to it, guarded **Show all** in Chrome and Safari |
| [71](71-step2-automatic-password.md) | Automatic password on step 2 after a pick or a typed username: one exact-host login, an account shown by the page and no other, once. Replaces the page check of 14 |

## Second pass

The first 26 findings stay the baseline. Finding 10 is corrected, not reopened: the Mac SDK archive contains `WebDefault` and `RpIdVerifier<public_suffix::ListProvider<tld_list::TLDList>>::assert_valid_rp_id`. The iOS slice has the verifier and does not contain `WebDefault`. A runtime `co.uk` rejection was not run, so the Swift suffix check is still the filed bug and SDK enforcement is still not proven.

Checked again and not filed:

- First-party code still does not hash passwords, derive keys, encrypt ciphers, generate TOTP, or sign passkeys or SSH challenges. `Native/SSHAgent` parses PEM and hands keys to the agent. `Vendor/RustCryptoSshKey/src/private/rsa.rs` builds the private key from `p` then `q`.
- `PasswordSave.payload` copies the server object and replaces the password, its revision, and history. `LoginDraft.payload` keeps the original JSON and overwrites name, notes, username, password, TOTP, and URIs, so passkeys, attachments, and custom fields stay in the body. History is prepended. The tests that assert this were not run.
- Passkey PRF and `largeBlob` are rejected. A counter other than `"0"` is refused. Assertion `saveCredential` throws.
- Duplicate organization memberships are skipped. Org secrets require `viewPassword == true` (`VaultReader.swift:100`). `hidePasswords` is stored on the collection and is not a second reveal switch.
- Current Vaultwarden `auth::refresh_tokens` re-encodes a JWT around the existing `device.refresh_token`. `refresh_login` does not replace that column. A lock during refresh discards the new JWT and leaves the keychain copy usable. That is not a new finding. Finding 09 is still the missing revoke. Finding 23 is still the non-atomic keychain replace.
- Sign out is disabled while `busy`, on iPhone and Mac. The generation check still drops decrypted items after lock. It does not cancel a POST that has already started, which is finding 27.
- Attachment preview draws PDF pages with `CGPDFDocument` and rejects encrypted PDFs. Text is capped at 1 MB and the download loop at 10 MiB. ImageIO thumbnails are capped at 1600 px. No PDF JavaScript runner is linked.
- `Shared/Resources/public_suffix_list.dat` says `VERSION: 2026-10-07_07-28-19_UTC`. It includes `co.uk`, `github.io`, `pages.dev`, and `blogspot.com`.
- Search, the Apple code index, and Spotlight indexing do not store passwords, seeds, card numbers, or notes. iOS copies set `localOnly` and an expiry. The Mac clipboard remains finding 20. There is no vault export and no share sheet. Logs that I found do not print secrets. One account is stored. The server URL is chosen at login.
- Findings 01, 02, and 11 compose, and the composition is not a separate bug. The app-group SSH socket is still finding 01. Same-user readers of that container are the audience for finding 30.

I did not run the app, the Swift test suite, the Chrome tests, or a live login. I did not launch the browser socket inside the sandbox. I inspected the code signatures of a development-signed `Vault.app` main binary, its AutoFill appex, and `libvault_ssh_bridge.dylib`. Vaultwarden's refresh path was read from current `dani-garcia/vaultwarden` `src/auth.rs` (`refresh_tokens`) and `src/api/identity.rs` (`refresh_login`, `get_device`).
