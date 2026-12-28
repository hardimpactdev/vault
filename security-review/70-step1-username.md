# 70 — Typed step-1 username and narrowed step-2 picker

A login that asks for the username first now carries that username to its password step.
The password picker lists only that account's exact-host logins and offers **Show all**.
Builds on the contracts of notes 68 and 69. No click check of note 58 changes.

## Capture (`inline.js`, Chrome and Safari)

- The text the user last typed in each username field stays in a `WeakMap` in the content
  script. A script `input` event, an empty field, a Vault fill, `pagehide` and disposal
  delete it. No key press is sent, stored or logged because of this feature.
- A page is step 1 only if it is HTTPS, has no password, new-password or code field on
  screen, and has one filled, valid username field whose text is exactly what was typed.
  What counts is whether the user can see the secret field, also when it is disabled,
  read-only or `aria-hidden`. One that is tiny, off the page, clipped or in a collapsed
  section does not count. The form and
  all its submit buttons must pass `allowedAction`: same origin, HTTPS, no explicit GET.
- A trusted submit, a trusted click on the button Vault itself would press, or a trusted
  plain Enter starts a submission. It is sent only when one of these proves it real:
  - The browser sends the form by POST: the submit was not cancelled, the form as the page's
    handlers left it is a POST of this origin, and the navigation that follows is not a GET.
    Until that navigation starts, nothing the page shows counts. A missing or invalid method,
    also with React's placeholder action, or one changed to GET at the last moment, is a GET.
    A blank frame, or a window Vault cannot reach, reports no navigation. A form that goes
    there or is in one counts only if its method was still POST when the submit event left the
    page, after the page's last handler. Everywhere else the navigation alone tells, so a
    handler on the window can still make the form a POST. `method=dialog` sends nothing.
    A press alone is never proof: a required control that is empty, or a button that a
    handler disabled, stops the form without a word. If the page keeps the submit event from
    Vault, a press that sends the form only means that a navigation will decide.
    Nothing is decided
    while a key, press, submit or navigation is still with the page's handlers, even if they
    already show step 2. Opening and filling step 2 wait for that decision.
  - The page starts a navigation of this origin (`navigate` event of the Navigation API),
    also a reload. By POST it counts at once. Any other next page counts only when it has
    replaced this one (`pagehide`), because a script can still send the form by GET while that
    page loads. Until then only that decides, also if the user presses a key. A Stop, or a
    Reload by the user (a second `beforeunload`), ends it.
    It is a GET submission, and not recorded, if the username is in the query,
    or if the address is a form's action with a query of its own controls. The event's form
    data does not tell, because it follows a method that a script restored; but a POST to
    exactly the form's action counts, whatever query that has, if the form was a POST all the
    time. If several navigations start together, one GET is enough. A new route of the same
    document sends nothing, so its query does not matter; but it proves nothing either. The
    same goes for a next page that a router turns into a route (`navigatesuccess`).
    Only the username's own window counts, or one around it that opens another page. Vault
    listens in every frame of this origin, hidden ones too, while an attempt is pending.
    Another frame matters only if it receives the username's form. Its routes, pages and
    fields say nothing about this login.
  - The page asks for a password or code. This
    counts after 50 ms, because a script can send the form and show step 2 in one go, and the
    browser reports the navigation later. The step-2 picker waits for that. A script can also
    hide the username or change the route while it is busy, and send the form by GET after
    that, whatever its method was. So neither counts, however long it lasts and whatever the
    user does meanwhile. If the username is gone, the attempt stays open for up to five
    minutes, until the page asks or sends something.
  - A script can send the form to a window without navigation events. The browser reports each
    change of the form's `method` and `target` while an attempt is pending, so a script cannot
    hide one by restoring it. Only a form that was a POST all the time counts, before and after such a frame has loaded. The frame's address can prove a
    GET, but never a POST, because a redirect takes the query away.
  - Step 1 is recorded before the first request of step 2. A password in another frame is
    step 2 once the username is gone, and a password or code field with the focus counts
    while its section is still opening. A card field never does. While the username stays, another frame's password says nothing.
- That the page goes away proves nothing. The browser's own Reload and address bar send no
  `navigate` event, and a step through the history (`traverse`) ends the attempt. It is
  decided at `beforeunload`, so a page that then hides its form behind a spinner does not
  look like step 2.
- A submit event from an open shadow root loses its target after dispatch, so the form and
  button are kept from the capture phase.
- While the username is still there, it is dropped after 10 seconds, when its click was cancelled, when the user types, presses
  another key or uses another control, or when a script puts other text in the field.
  Enter makes the browser click the default button, so a cancelled click covers Enter too.
- The username is trimmed and at most 256 UTF-8 bytes. A longer one is ignored, never cut.

## Storage

- **Chrome.** `step1-username.js` holds `{origin, username, time}` per tab, in worker memory
  and `chrome.storage.session` (memory-only, closed to content scripts). An alarm removes it
  after five minutes, also when Chrome stopped the worker (permission `alarms`).
  `recent-account.js` still stores no username.
- **Safari.** `remember-username` puts it in the broker's memory (`step1Users`), per profile
  and tab. It works while Vault is locked and survives the first unlock. A lock,
  `invalidate()` or a request without a username removes it. On the Mac a typed username
  starts Vault in the background if it is not running, without an unlock
  (`SafariMacTransport`); otherwise the first unlock would list every account.
- Both keep it five minutes, for one tab and one exact origin. When the tab shows another
  origin, a typed username and a Vault pick that still waits for its password both end, also
  if the user comes back. The workers follow `tabs.onUpdated`. An address the browser hides
  from the extension counts as another origin. Safari's worker keeps the tab, document and
  origin of the login in session storage (permission `storage`), never the username, so
  this also works after Safari stopped it. That mark stays until Vault confirms that it
  forgot; until then neither a list nor a password is asked for in that tab.
- A new login replaces the one before it even if its name or pick does not reach Vault.
  Safari's worker marks the login as begun before it sends it, and as known only after Vault
  confirmed it. If that fails, Vault has to forget everything it has for the tab before step 2
  asks: the worker sends an empty username, which also ends a login that was complete and
  waited for its code. The new name is not kept, so the list then shows every account.
- A page can use a filled username at once and take the tab elsewhere. Both workers check the
  tab again after they stored the pick.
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
- A page that handles the submission and then goes back with `history.back()` is not
  recorded, because that looks like the user's Back.
- A page that handles the submission and then opens another page with the username in the
  query is not recorded, because that sends the name by GET.
- A page that handles a form without `method=post` whose `target` is a blank frame or another
  window, and then shows step 2, is not recorded, because a script can have sent the form
  there by GET without a trace.
- A script that copies the name into a form of its own and sends that by GET into a blank
  frame leaves no trace. If the page then moves on, step 1 is recorded.
- A page that shows step 2 and sends the form by GET more than 50 ms later is recorded.
- In WebKit nothing tells a user's Reload while a script's next page loads from that page.
- A page can measure the picker's height (note 58), so it can tell a short list from a long one.

## Tests

`Tests/Chrome` (`inline-viewport`, `inline`, `picker`, `recent-account`, `login-submit`,
`inline-activation`), `Tests/Safari` (`background`, `packaging`), `MacTests/ChromeProtocolTests`
and `Tests/SafariBrokerTests`. `Scripts/chrome-step1-proof.mjs` runs the extension in real
Chrome with trusted input: the capture cases, leaving a site and coming back, and the alarm
after the worker stopped. It needs no Vault app. The same capture cases passed in a
`WKWebView` with Safari's packaged scripts. `MacTests/SafariExtensionTests` loads the
packaged Safari extension in WebKit's extension runtime, with the real broker: typed names
and picks from the picker, leaving a site and coming back, and what counts as a submission.
Not tested here: Safari itself, and Vault's lists in a live Chrome.
