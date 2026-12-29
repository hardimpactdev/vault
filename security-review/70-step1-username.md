# 70 — Step-1 username and the narrowed step-2 picker

On a login with separate username and password steps, the password picker lists the logins of
the username from step 1 and offers **Show all** for the rest. Builds on notes 68 and 69. The
settle and occlusion rules of note 58 (V2) apply unchanged.

## What is captured

`inline.js` keeps the text of a username field after each trusted `input` event, in a
`WeakMap` in the page's isolated world. An untrusted `input` event, an empty value, a Vault
fill, `pagehide` or a reload of the extension removes it. Typing alone sends nothing.

The username leaves the page once, when the user submits step 1:

- **Page.** Top frame, HTTPS, no visible password, new-password or code field, also none that is
  read-only or disabled, and exactly one visible username field with text. Its value is exactly what the user typed, it is valid, and
  the form passes `allowedAction` (no explicit GET, no other origin). At most 256 UTF-8 bytes
  after trimming.
- **Gesture.** A trusted `submit`; a trusted click on a visible, enabled submit or Next button
  of this step; or a trusted plain Enter in the field. Recovery, sign-up and SSO buttons do
  not count (`submitScore`, shared with automatic submission).
- **Native submission.** Judged after the page's handlers ran, by its effective method, action
  and target. Only a same-origin HTTPS `POST` in this tab records. A missing, invalid or
  changed method is GET and is refused.
- **Script-handled submission.** Records when the page moves on within ten seconds: a route
  change, the username hidden or removed, a password or code field shown, or a same-origin
  navigation the page started. Back, Reload and an address typed in the browser do not count.
  A click or Enter that the page cancelled counts only if the page has already moved on when
  its handlers finish. More typing, other text set by script or a click on another control
  ends the wait. The text is compared also when the page has removed the field, so a page that
  replaces the text and removes the field in one turn records nothing.

A transition is judged from the page's present state. Nothing records attribute history or
compares URL queries, and no transition is delayed.

## Where it is kept

| | Chrome | Safari |
| --- | --- | --- |
| Store | `step1-username.js`: worker memory and `chrome.storage.session` | `SafariCredentialBroker.step1Users`, in memory |
| Key | tab, exact origin | profile, tab, exact origin |
| Ends | 5 minutes, another origin in the tab, tab closed, a Vault login pick | the same, and a lock after an unlock, or `invalidate()` |

- The five minutes start at the submission: the content script sends its time with the username.
  A slow delivery, starting the Vault app, a read or an unlock does not extend them, and a
  username that arrives after them is not stored. Chrome adds an alarm,
  which needs the `alarms` permission, so a suspended worker still clears the entry.
- It is never written to disk, logged or returned to a page. `recent-account.js` still holds no
  username. Safari unloads its idle background script, so that script keeps the tab's origin,
  document and submission time in `storage.session` (memory only, `storage` permission), to tell
  Vault when to forget the entry. The username is only in the broker's memory.
- A typed username clears an earlier pick (`recent`, `nextPassword`), so that account's password
  is not filled automatically on step 2. A pick clears a typed username.
- A submission can replace its document before the worker runs. As for a password capture in
  Safari, the live document is therefore not required. The sender must be the top frame, and
  its origin must still be the tab's exact origin.
- Safari's `remember-username` works while Vault is locked, reads no vault data and never
  unlocks. On the Mac it starts the Vault app in the background if it is not running, because
  only the app's memory holds the username.

## The narrowed list

`list-login`, `filter` (Chrome) and `list` (Safari) take an optional `field` and `showAll`;
Chrome also takes `usernameHint`. With `field: "password"`, the exact-host logins are reduced to
those whose trimmed username equals the step-1 username, ignoring case. For a Vault pick, the
username is that of the picked item. When this hides other exact-host logins the reply has
`narrowed: true`, and `totalCount` counts all of them, also when no login matches.

- Only the rows in the reply are offered and can be selected. Related-domain logins never appear.
- The page and `inline.js` learn neither the labels nor whether the list is narrowed.
- An ordinary recent account is no step 1. Chrome then sends `showAll: true`, and the account
  only marks its row.
- **Show all** is a row in the extension's own frame. It needs `event.isTrusted` and
  `confirmVisible`, and the worker runs `verify-inline` first. The old offer ends with the click,
  and the new rows settle in full.
- A page can turn the focused username field into the password or code field. The open username
  picker then withdraws its rows at once, and the picker for the new field replaces it. In
  Safari a password picker takes over the earlier offer until it has its own, so an unused
  unlock survives this as well.
- In Safari the new offer is taken before the old one is cancelled, so an unlock that nothing
  has used survives.

## Accepted limits

- Same tab and exact HTTPS origin only. A handoff to an SSO origin is not followed.
- After a page cancels `submit`, its later script decides what happens. A page that then calls
  `form.submit()` with GET (after showing step 2, in a hidden or blank frame, or after changing
  `method` or `target`) is not detected. A content script cannot foresee it. The entry holds only
  the user's own username, in memory for five minutes. It narrows one list that has **Show all**,
  and can continue one password step under the checks of [note 71](71-step2-automatic-password.md).
- A page that cancels the click or key itself and moves on later is not followed. Step 2 then
  lists every login. The same holds for a page that rewrites the typed text, for example to
  lower case, before it submits.
- A Next button that is not a submit button is recognized by the same English, Dutch and German
  words as automatic submission. Others need Enter or a submit button.
- A page that stops `submit` events in a capture listener on `window` before Vault's own can hide
  a native GET. The effect is limited as above.
- Any form with one username field looks like a step 1, for example a newsletter form.
- Safari has no occlusion tracking (note 58).

## Tests

Node: `inline-viewport` (capture, with the browser's event order in `step1-fixture.mjs`),
`recent-account` (store), `inline`, `picker` and `Tests/Safari/background`. Swift:
`SafariBrokerTests` and `ChromeProtocolTests`. `LoginDetectionTests` renders both narrowed
states in WebKit.

The capture and the narrowed picker were also driven with trusted DevTools input in Chrome for
Testing 159, with synthetic pages and a stand-in native host. Not tested here: the signed Mac
app with Chrome, live Safari, and any real website.
