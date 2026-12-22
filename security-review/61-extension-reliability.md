# 61 — Extension reliability (review V4, V5 and five Low items)

From the 2026-11-10 review. Replaces an unmerged earlier proposal; its useful parts are ported here.

## V4 — the first request after the Chrome worker sleeps was dropped

Chrome stops the extension worker when idle. On wake, `inlineEnabled` started as
`false` and became `true` only after the async `chrome.permissions.contains`.
`trustedContent` read the flag at once, so the message that woke the worker was
refused: no picker on the first focus, a lost password save, and a passkey sign-in
rejected with `NotAllowedError` instead of falling back to Chrome.

Now one stored promise (`inlineReady()`) settles when the website-access state is
known. `trustedContent` (open/close picker, automatic login and code, passkey, save,
passkey offers), `fill`, `activateInline`, `report` and `showFeedback` wait for it.
Without website access the waking message is still refused.

Safari: `SafariExtension/background.js` has no such flag. Its content scripts come
from the manifest, and every request is checked against the page itself. Nothing to change.

## V5 — superseded by H5

Safari inline cards are disabled. The browser scope decrypts logins only.
The shared desktop session may contain cards, but the Safari broker cannot
list or release them. See [58](58-picker-hardening.md).

## The page's own sign-in click reached Vault as "no click"

Cause, read from webauthn.io's page: its Authenticate button is a default submit
button inside the sign-in form. The click fires a trusted `submit`; the page calls
`preventDefault()`, fetches its options, then calls `navigator.credentials.get()`.
`browser-content.js` `onSubmit` called `consumeGesture()` on every trusted submit,
before it knew whether there was a password to save. That reset the gesture, so the
passkey request that followed had none and went the passive way (`choose: true`).

Now one trusted press, Enter or Space allows one password save and one passkey
request, each used once (`consumeGesture("save")`, `consumeGesture("passkey")`).
`onSubmit` checks the gesture last, only when it will actually send a save. The
gesture window stays 5 seconds, which covers the page fetching its options. A
request with no gesture, or with an older one, stays passive; a second request on
the same gesture is passive; `create()` without a gesture still falls back to Chrome.

## Stuck requests (ported from the earlier proposal)

- Page scripts (`executeScript`) and tab messages the worker waits on time out after
  15 seconds ("The page did not respond. Reload it and try again."). This includes
  the passkey panel's geometry read, which did not exist when that proposal was written.
- The toolbar/automatic fill lock records when it was taken and expires after
  135 seconds (longer than the 120-second native timeout). Only the request that took
  it releases it, so a late `finally` of an expired request cannot free a newer lock.
- A memory-only diagnostics log in `chrome.storage.session` (trusted extension
  contexts only, gone when Chrome quits): 50 entries, area plus error text, URLs cut
  to their origin, 300 characters at most. No field values, account names,
  credentials or native payloads. It records fill, automatic-fill, inline, setup,
  passkey and worker errors and lock recovery. The options page lists them with Copy
  and Clear; the error popup links to it. Copy is an explicit click and adds the
  extension and Chrome versions, the last connection check and the access state.
- Its version numbers and README text were not ported.

## Low items

- **Class names:** `detector.js` no longer scores `className` as text. Only explicit
  one-time-code words in a class (`otp`, `totp`, `2fa`, `mfa`) add a code hint, so a
  `bg-token-surface` or `form-code` input no longer counts as a code field and no
  longer aborts a login fill.
- **Card fill:** outside a form or fieldset, card fields group by the nearest
  section, article, aside, dialog or form/region role that holds a card number; a
  card number outside such elements owns its largest ancestor without another card
  number. A field in no group stays alone and is never filled. Two security-code,
  expiry, month or year targets in one group refuse the fill. A combined expiry tries
  the trimmed separator before none (`MM / YY`, maxlength 5 → `09/28`). A one-word
  holder fills the given name and leaves the family name empty. A month outside 1–12
  is never written (month and combined expiry fields stay empty).
- **Safari capture:** the account field is found by `autocomplete` username/email on
  any text input, `type=email`, or a name or id such as `username`, `user[email]`,
  `user_login`, `loginEmail` or `user-name`; explicit fields win over name matches.
  A route change between focus and submit keeps the capture: the background compares
  the sender's origin, as Chrome does, and still requires the same document nonce.
  Generated passwords dispatch `input`/`change` with `composed: true`.
- **Passive offer loops:** a page could post offer and withdraw messages in a loop,
  and each round opened the native panel, which takes focus. Requests without a page
  gesture (conditional offers and gesture-less `get()`) now open at most one panel at
  a time per document. After the page withdraws an offer or the user dismisses it,
  the next one waits 2, 4, 8, 16, then 30 seconds (reset after a minute without one).
  During the wait a conditional request keeps running in Chrome and a gesture-less
  `get()` goes to Chrome. A real click is never limited and ends the wait. This
  corrects note 52's statement that passive offers do not take focus: they do (build
  127), and this limit is the guard.

## Historical checks before Wave 2

Node (`node --test Tests/Chrome/*.test.mjs Tests/Safari/*.test.mjs`): 184 pass, 0 fail (162 before this slice).
New: `background-cold-start` (first focus, first save and first passkey create
answered when the message arrives before the permission check; still refused
without access), `passkey-gesture` (a click or Enter that submits a password-less
form, then fetches options, stays explicit for `get()` and `create()`; a login submit
saves and keeps the passkey's gesture; one gesture, one request; no or old gesture
stays passive; the offer loop limit and its reset by a real click),
`background-recovery` and `diagnostics` (ported), and new cases in `fields`,
Safari `password-fields` and Safari `background`. Each new case except the
no-gesture controls fails on the base `c66c26b`.

Swift, in the build VM: `Scripts/test-vm.sh` passed in full at the slice's test code (own simulators): Mac 409 tests, 3 skipped, 0 failures; iPhone 287 and iPad 287, 0 failures; Rust SSH agent 171 + 6; forwarded OpenSSH; Node 184.  The first full run had one failure, the new `card-sections` fixture, which led to the section rule above.
Current test `SafariBrokerTests.testBrowserScopeOmitsCardsFromTheEncryptedCache`
checks that only the login survives in the Safari browser scope.

Runtime proof in real Chrome 157 in the build VM, driven by
`Scripts/chrome-extension-reliability-proof.mjs` (DevTools pipe, trusted mouse and key
events, local HTTPS server mapping `github.com` and `shop.example`). Vault is the Debug
build with `VAULT_UI_DEMO=1 VAULT_BRIDGE_DEMO=1` (public fixture login, public Visa test
card, one made-up "Demo identity" passkey that is never signed; the fixture logs
`demo-assert` when the host reaches the SDK sign step). The driver records only the
`mode` and `choose` of each native request the worker sends. Each run used this branch
and the base `c66c26b`, one Vault instance at a time, under the GUI lock.

| Check | base `c66c26b` | this branch |
| --- | --- | --- |
| Page click (submit, fetch, then `get()`), Vault unlocked, one match — headed Chrome | arrives as `choose: true` (passive); no sign step | arrives as `choose: false`; host goes to the sign step with no prompt or panel click (`demo-assert verified=true`) |
| `get()` with no click — headed | `choose: true`, no sign step | `choose: true`, no sign step |
| Same two checks, headless (three runs) | `choose: true` both | `choose: false` / `choose: true` |
| Cold worker, first passkey click (worker target closed first) | reached Vault | reached Vault |
| Cold worker, first focus on a login field (click) | picker opened | picker opened (4 of 4 runs where the worker was stopped) |
| Login fill (pick "GitHub") | filled and submitted to `/session` | filled and submitted to `/session` |
| Card fill (`card-checkout`) | number, holder, CVC filled | number, holder, CVC filled |

The headless runs could not show the sign step: Vault's native panel is shown only
while Chrome's window is focused, and headless Chrome has no focused window, so the
sole match waits. The headed run activates the tab over DevTools.

**V4 was not reproduced live.** With the worker stopped (its target closed over
DevTools), the base build still answered the first passkey click and the first focus.
In this Chrome the permission check settles before the waking message is handled.
A click also sends two open requests (`pointerdown` and `focus`), so one dropped
request would not show there. A natural idle stop never happened while the DevTools
pipe was attached (the worker stayed up for 90 s), and the cold Tab-focus runs could
not keep the worker stopped. V4 stays proved by the Node test, which fails on the base
and passes here; the live runs show the fix does not break the cold path.

In the first run the branch's cold focus showed no picker within the 5 s
the driver then waited; after the wait was raised to 10 s, all cold focus runs opened it.

## Limits

- The cold-worker fix waits for one `permissions.contains` call; if Chrome rejects
  it, inline access counts as off for that wake, as before.
- The 5-second gesture window is unchanged. A page that waits longer than that
  between the click and `get()` is treated as passive and waits for a click in the panel.
- The passive-offer limit lives in the content script, per document. A page that
  reloads itself starts a new document; each reload is a full navigation the user sees.
- Safari card fill was removed for public release.
