# 58 — Inline picker hardening (review V2, V3, V18 and four Low items)

Changes the results of notes 02, 12 and 13 (see the end). Note 69 changes the settle time for
lists the user refines by typing.

## V2 — a page overlay could cover the picker and take a card in one click

The attack: the page focuses a `cc-number` field from script, waits for Vault's
picker, then shows its own `popover` with `pointer-events:none`. That popover sits
above Vault's in the top layer, hides it, and lets clicks through. `intact()` used
`elementFromPoint`, which skips `pointer-events:none`, so the check passed. The page
also learned when rows appeared from the picker's `postMessage(height, "*")`.

### Behaviour now

1. **Clicks need a settled, visible picker** (`picker.js`, all actions: rows, Unlock,
   Try again, Generate, Save, Update). A click is refused unless the picker has shown
   the same content for 500 ms. In Chrome the frame also observes itself with
   `IntersectionObserver` v2 (`trackVisibility: true`, `delay: 100`). A click counts
   only if Chrome has reported the whole frame visible (`isVisible`, ratio ≥ 0.99)
   for 500 ms before the click, and still does one observer period (180 ms) after it.
   New content, or any report of "not visible", restarts the wait. A refused click
   shows "Vault was covered or just changed. Look, then click again."
2. **Card suggestions need a user gesture** (`inline.js`). They open only after a
   trusted `pointerdown` on that field, or a trusted Tab whose default focus move
   landed on it (checked after the key event, so a page that cancels Tab and calls
   `focus()` itself does not count). A script `focus()`, the mutation/route
   re-inspection and feedback messages never open card mode. Logins still open on
   focus (autofocused login fields), and rely on point 1.
3. **Top-layer checks** (`inline.js` `intact()`, used before load, unlock and select
   by both workers). Besides the old geometry, opacity and hit tests, the picker is
   "not intact" when another open popover overlaps it, a modal dialog is open, an
   element is fullscreen, or a view transition runs. The worker's check also
   searches open shadow roots. Closed shadow roots cannot be searched.
4. **No size messages to the page.** Rows and lock state resize only through the
   extension worker (`resize` → `resize-inline`), in Chrome and Safari. Only the
   "Connection interrupted" notice still goes through `postMessage`, with the
   height of its fixed text.

### What was proved

- Node: `Tests/Chrome/picker.test.mjs` (settle time, occlusion reported before and
  after the click, content change during the wait, no size messages),
  `inline-viewport.test.mjs` (overlapping popover, modal dialog, fullscreen; a
  non-overlapping popover still allowed; card opening only on trusted press/Tab, not
  on script focus or a cancelled Tab).
- WebKit fixtures (`LoginDetectionTests`): script focus on a card field no longer
  opens the card picker; login pickers still render in light and dark.
- Real Chrome in the build VM: see "Runtime proof" below.

### Limits

- **Chrome:** IntersectionObserver v2 computes occlusion at most every 100 ms. An
  overlay shown less than about 100 ms before the click, and removed within about
  100 ms after it, can fall between two observations. The page cannot see the
  pointer while it is over the picker, so it must guess the moment of the click.
  Card mode also needs the user's own press on the card field first.
- **Safari** has no IntersectionObserver v2. A closed shadow root can hide a
  decoy from top-layer checks. The timer alone cannot authorize a card release.
  The extension rejects card requests and the native protocol accepts neither
  card mode nor card receipts. The remaining limitation applies to non-card UI.
- The page can still measure Vault's popover host box, so it can still infer the
  picker's height (row count, lock state). Removing the message closes only the
  explicit channel. A fixed-height picker would close it fully at a UX cost.
- `Studio/Web/checkout.js` is a design mock and still opens card mode on focus.

## V3 — Safari inline list offered related-domain logins

`SafariCredentialBroker` now lists `groups.exact` only, as Chrome does. A login that
only shares the registrable domain is not listed and cannot be selected by guessing
its id (it is not in the offer). It remains in the app's chooser, marked related.
Test: `SafariBrokerTests.testInlineListOffersExactHostOnlyForDefaultMatches` (default
match for `laravel.com` on `id.laravel.com`).

## V18 — focus ring in light mode

`button:focus-visible` uses `light-dark(#202024, #eee)` (the picker's text tokens,
DESIGN.md "Browser-side pop-ups"). Contrast: light 15.6:1 on the panel, 13.6:1 on
hover; dark 13.4:1 and 10.2:1. It was 1.04:1. Safari resources regenerated.

## Low — Host match ignores the port

`DomainMatcher.matches` with `match == .host` now compares ports (missing = 443), as
Bitwarden does. Default (base-domain) matching still ignores the port; Exact compares
the whole string. Callers checked: `exactHostOnly` groups (Chrome and Safari inline
lists), password save (`PasswordSaveRequest.matches`, `PasswordSave.payload`), iOS
and Mac AutoFill, passkey save, recent selection. Conn's matcher in
`Mac/ChromeProtocol.swift` already compared ports and is unchanged. Test:
`VaultTests.testHostMatchIncludesThePort`, including password save on `:8443`.

## Low — forms with no `method`

A missing or invalid `method` defaults to GET. Many login and checkout forms
omit it because JavaScript handles the submission.

- Vault refuses explicit GET forms and unsafe submitter overrides before filling.
  It checks disabled buttons and controls outside the form that belong to it.
- Before writing a sensitive value or dispatching a fill event, Vault installs
  a capture listener on the window and, when needed, the shadow root. It checks
  again during bubbling in case a handler changed the destination or method.
- If the form carries a filled password, code or card value, Vault cancels an
  effective GET or unsafe POST, including a submitter override. It leaves values
  in place so site handlers can read them. Exact inert React actions still work.
- `requestSubmit()` fires the guarded event. Direct `form.submit()` calls skip
  that event and cannot be stopped by this guard.

`fields.test.mjs` covers repeated blocked submissions, script-handled forms,
changed submitters, replaced forms and reformatted card numbers. The WebKit
fixtures are `method-less-spa` and `method-less-get-guard`.

## Low — card fill wrote to fields the user cannot see

Card targets smaller than 4×4 px, outside the page (left of or above the page
origin, or beyond its scroll size), or clipped away (`clip-path: inset(50%)`,
`clip: rect(0 0 0 0)`) are skipped. If the card number field is hidden the fill is
refused. Fields below the fold of a long page are still filled. The four existing
card fixtures are unchanged. Test: `fields.test.mjs`.

## Runtime proof

Real Google Chrome in the build VM, headless (`--headless=new`), driven over the DevTools
pipe by `Scripts/chrome-overlay-proof.mjs`. Clicks are trusted `Input.dispatchMouseEvent`
events. Vault is the Debug build with `VAULT_UI_DEMO=1 VAULT_BRIDGE_DEMO=1` (public
fixture login for github.com and a public Visa test card, `4111 1111 1111 1111`). The
fixture server maps `github.com` and `shop.example` to a local HTTPS server. The
extension copy is granted `https://*/*` at install instead of through the setup page;
the native host manifest lives in the temporary profile. Attack page:
`Tests/Chrome/Fixtures/overlay-card-attack.html`. The decoy is an opaque full-screen
`popover` with `pointer-events:none`, shown 800 ms after Vault's picker; the driver
then clicks the decoy's button, which lies over the picker's first row.

Results from the final code. In all
four full runs, every overlay scenario leaked on `main` and none leaked on this branch.
The closed-shadow scenarios were added in the last two runs.

| Scenario | `main` 003f25d | this branch |
| --- | --- | --- |
| Card field focused by script, decoy | **Card taken** (number, expiry, CVC, name) | Picker never opens |
| User clicks card field, decoy | **Card taken** | Picker closes when the decoy appears (top-layer check); nothing filled |
| Password field focused by script, decoy | **Password filled into the page** | Same: closed, nothing filled |
| User clicks card field, decoy in a **closed** shadow root | **Card taken** | Picker stays (Vault cannot see the decoy). Chrome reports it occluded; the click is refused with "Vault was covered or just changed"; nothing filled |
| Password field, decoy in a closed shadow root | **Password filled** | Same refusal; nothing filled |
| Control: click card field, pick the card (`card-checkout`) | Filled | Filled |
| Control: click username, pick the login (`classic`) | Filled and submitted | Filled and submitted (page moved to `/session`) |

This proves that Chrome's occlusion test counts a `pointer-events:none` element in the
top layer as covering the frame. One earlier run of an intermediate build had both
control fills refused: the picker kept its first 60 px height, so its own frame
clipped the rows and the visibility test failed. The final code treats clipping by
its own frame as visible (the page viewport and page content still count), with a
Node test for it. The cause of the late resize in that run was not found.

Not run: Safari (no automation of Safari's extension UI in this slice). The Safari
behaviour above is proved only by the shared Node and WebKit fixture tests.

## Earlier results this changes

- **02** — "Hardened" did not cover top-layer overlays with `pointer-events:none`.
  Now: settle time plus IntersectionObserver v2 in Chrome, gesture-only card
  opening, and top-layer checks. Safari limit above.
- **12** — "Fixed" was true for Chrome only; Safari listed related matches. Now
  fixed in Safari too, and Host match includes the port.
- **13** — "Fixed" covered only an explicit `method="get"`. Missing and invalid
  methods are now guarded at submission, for passwords, codes and cards.

## Tests

- Node: 162 pass, 0 fail (`node --test Tests/Chrome/*.test.mjs Tests/Safari/*.test.mjs`).
- `Scripts/test-vm.sh` at 861c08c (all Swift and JS changes of this slice): passed. Mac
  397 (3 skipped), iPhone 275, iPad 275, Node 161, Rust and forwarded-OpenSSH checks.
- At the final head two more full runs failed only in Mac window-server tests
  (`ChromeActivationTests`, `ChromePasskeyPanelTests`, then
  `LockScreenStartupInvestigationTests`), while other apps held the VM's screen
  (another Vault app and a notification alert were in front). Rerun alone at the final
  head with the script's commands: those three classes 14/14, iPhone 275, iPad 275,
  Node 162.

## Public release, H5

Vault disables inline card fill on both Safari platforms. The Mac bridge has a
single request and response with no live document lease during a native prompt.
The iOS extension cannot present a trusted sheet over Safari. The shared picker
also refuses card rows without occlusion tracking or a recipient. Login and code
matching, saves and native passkeys remain available.
