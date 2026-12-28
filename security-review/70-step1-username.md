# 70 — Typed step-1 username and narrowed step-2 picker

A login that asks for the username first now carries that username to its password step.
The password picker lists only that account's exact-host logins and offers **Show all**.
Builds on the contracts of notes 68 and 69. No click check of note 58 changes.

## Capture (`inline.js`, Chrome and Safari)

- The text the user last typed in each username field stays in a `WeakMap` in the content
  script. A script `input` event, an empty field, a Vault fill, `pagehide` and disposal
  delete it. No key press is sent, stored or logged because of this feature.
- A page is step 1 only if it is HTTPS, shows no password, new-password or code field, and
  has one filled, valid username field whose text is exactly what was typed. The form and
  all its submit buttons must pass `allowedAction`: same origin, HTTPS, no explicit GET.
- A trusted submit, a trusted click on the button Vault itself would press, or a trusted
  plain Enter starts a submission. It is sent only when it proves real: the submit was not
  cancelled, or the page moved on (new address, page left, field gone, password field shown).
- It is dropped after 10 seconds, when its click was cancelled, when the user types, presses
  another key or uses another control, or when a script puts other text in the field.
  Enter makes the browser click the default button, so a cancelled click covers Enter too.
- The username is trimmed and at most 256 UTF-8 bytes. A longer one is ignored, never cut.

## Storage

- **Chrome.** `step1-username.js` holds `{origin, username, time}` per tab, in worker memory
  and `chrome.storage.session` (memory-only, closed to content scripts). `recent-account.js`
  still stores no username.
- **Safari.** `remember-username` puts it in the broker's memory (`step1Users`), per profile
  and tab. It works while Vault is locked and survives the first unlock. A lock,
  `invalidate()` or a request without a username (tab closed) removes it.
- Both keep it five minutes, for one tab and one exact origin. Another origin ends it.
- The message can arrive after the submission replaced the page. The workers then rely on the
  browser's own sender tab and origin, and require the tab to still be on that origin.
- A Vault pick and a typed username replace each other. A typed one also drops the recent
  account of that tab. Otherwise an earlier pick could fill its verification code into the
  typed account's login.

## Narrowed list

- `field` (`username` or `password`), `showAll` and, in Chrome, `usernameHint` are valid only
  for login lists. A password list has no `query`. Other combinations are refused.
- The match is exact after trimming, ignoring case, among exact-host logins only. Related
  logins never appear.
- `narrowed: true` means other exact-host logins exist; `totalCount` then counts all of them.
  With no match, `suggestions` is empty and nothing can be selected.
- In Chrome `recentItemID` also ranks rows. The worker sends `showAll` when there was no
  step 1, so a recent login alone never narrows.
- **Show all** has the checks of a row: trusted click, 500 ms settled, unoccluded in Chrome,
  and the page-side check in the worker. The full list settles again, so a double click
  picks nothing. Chrome uses a `filter` frame on the open request. Safari takes the new offer
  before it cancels the old one, so an unused unlock survives.

## Limits

- Same tab and exact origin only. A sign-in that continues on another origin is not narrowed.
- A page that cancels the click itself and then moves on without a submit is not recorded.
- If Enter did nothing and the user leaves the page with browser controls within 10 seconds,
  the typed name is recorded. It only narrows a later list on that origin.
- On the Mac, Safari records nothing while the Vault app is not running.
- A page can measure the picker's height (note 58), so it can tell a short list from a long one.

## Tests

`Tests/Chrome` (`inline-viewport`, `inline`, `picker`, `recent-account`, `login-submit`,
`inline-activation`), `Tests/Safari` (`background`, `packaging`), `MacTests/ChromeProtocolTests`
and `Tests/SafariBrokerTests`. Not tested here: live Chrome and Safari.
