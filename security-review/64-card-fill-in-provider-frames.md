# 64 — Card fill in payment provider frames (build 136, Chrome 0.27.0, Safari 0.21.0)

Decided 2026-11-11. Note 57 listed card fields inside cross-origin
iframes (Stripe Elements, Braintree hosted fields, Adyen, Checkout.com, Chargebee,
Recurly) as a deferred limit. On such a checkout the card number, expiry and security
code live in the provider's frames, so Vault never saw them and the picker never
appeared.

## Behavior (Chrome)

- Pressing a hosted card number, expiry, security code or cardholder field, or
  tabbing into it, shows Vault's card picker under that field. The picker is drawn by
  the **top** document, as for every other field.
- Each card row shows **Fills into** followed by the receiving host, including
  any nondefault port. The worker takes it from the validated HTTPS origin.
  The selected frame and eligible sibling frames of that origin may receive the
  card. If the merchant has a different origin, even the cardholder name stays
  blank there. Fill those fields manually.
- Card fills still never submit.

## Rules as built

1. **The user's own gesture in that frame.** `frame.js` runs in HTTPS frames below the
   top frame and stays silent until one of:
   - a trusted `pointerdown` on a card field of that frame (reported 60 ms later, once
     the press has moved focus there);
   - a trusted Tab inside the frame whose default focus move landed on the field
     (checked after the key event; a cancelled Tab does not count);
   - a focus that arrived from another frame. The worker accepts this one only together
     with a trusted, uncancelled Tab reported within one second by another frame,
     **after which the focus was in this very frame**: either a Tab that moved focus
     into a child frame of a frame on this field's focus path (for example from "Name
     on card" in the page into the card number frame), or a Tab that left a sibling
     frame of the same origin (split hosted fields). When a Tab report arrives, the
     worker records the frame that holds the focus (the "landed" frame, read for up to
     300 ms because focus reaches another process a moment later). Each report is used
     once.
   A script `focus()`, including a provider's `element.focus()` API that the page can
   call through `postMessage`, never opens the picker: it carries no such report. If a
   page moves focus by script into the card field during that same Tab, the picker
   opens. That is the same strength as the top-frame rule of note 58 ("a Tab whose
   default focus move landed there").
2. **Only geometry and a role leave the frame.** The frame sends its field's role and
   box in its own viewport, nothing else, and never reads or sends a field value.
   Chrome content scripts cannot name frames (`runtime.getFrameId` is Firefox only), so
   the worker finds the path to the field through focus. The gesture put focus in the
   field, so each ancestor document's `activeElement` is the frame on the path. One
   script in every frame of the tab returns whether that document has focus, its depth
   (`location.ancestorOrigins`), its own `window.name` and address, and the content-box
   position of its child frames. The worker requires exactly one focused frame at each
   depth from the top down to the gesture frame. Each parent places its child by that
   child's unique name or address (a parent's `activeElement` can lag behind a press
   that moved between two of its frames), else by its `activeElement`. Border, padding
   and CSS scale are applied; browser zoom scales all frames alike. The top document
   adds its own frame element's live position, so scrolling moves the picker with the
   field.
3. **The picker lives only in the top frame**, with every protection of note 58: the
   500 ms settle time, IntersectionObserver v2 occlusion in Chrome, `confirmVisible`,
   the top-layer checks in `intact()` and the closed shadow root. A frame never draws
   Vault UI. The top opens the picker only while focus is inside a frame, and closes it
   when focus comes back to the page itself.
4. **Scope of a fill.** Only the exact origin selected by the gesture may
   receive the card. The worker inspects the top section to locate frame
   elements. Its card fields count only if the top shares the selected
   origin. If the page identifies a section, a same-origin frame directly below
   the top joins only if the section holds its frame element (same `name` or address),
   so a page with several card forms of one provider keeps them apart. Deeper frames
   cannot be placed that way. If the top section has a card number of its own, it is
   another card form and the top fills nothing. Two card numbers, expiries or security
   codes across the targets refuse the whole fill. Never a frame of another origin,
   never another tab. Each fill re-checks the top document, the gesture frame's document
   and its origin, and runs only in the listed documents by `documentId`.
5. **One recipient.** A separate merchant origin receives no credential
   payload. If the selected origin has no card number field, Vault refuses
   the fill even if a number field exists in the merchant page.
6. **No `window.postMessage` with page frames.** Frames, the top document and the
   worker talk only through `chrome.runtime.sendMessage` and `chrome.tabs.sendMessage`
   with an explicit `documentId`, and through `chrome.scripting.executeScript` by
   `documentId` or `allFrames`. No vault data enters page-visible attributes or
   messages. A Tab report carries one fact: focus moved into a child frame, or out of
   this document.
7. **Unchanged:** logins, codes and passkeys stay top-frame only. Frames still never
   get a login fill. All note 57 card rules hold inside frames: GET and cross-origin
   form actions are refused, typed text is kept, hidden fields are skipped, nothing is
   submitted.

## Detector fix found on a real Stripe page

Stripe's card form holds `<input name="hidden">`. A form's named controls shadow its
properties, so `form.hidden` was that input, and the detector treated every field in
the form as hidden. `visible()` now reads the `hidden` attribute through
`Element.prototype.hasAttribute`. This also helps login and code forms that have such
a control. Tests: `card-clobbered-hidden` (WebKit fixture), Node `card-frames-fields`.

## Permissions

No new permission. Website access stays the optional `https://*/*` grant of inline
suggestions. A second registered content script, `vault-card-frames`
(`detector.js`, `frame.js`), uses `allFrames: true` with `matches: https://*/*`. It
does not use `matchOriginAsFallback` or `about:blank` matching: hosted fields are real
HTTPS documents, and the top frame's detector already reaches same-origin
`about:blank` and `srcdoc` frames. After a gesture, and once at fill time, the worker
runs one small script in every frame of the tab (`allFrames`). It returns focus state,
depth, frame names, addresses and frame geometry, and at fill time each frame's
origin. Card scripts then run only in the matching documents.

## Safari

No inline card fill in Safari on Mac, iPhone or iPad. See [58](58-picker-hardening.md).

## Limits

- A focus that a provider moves by itself to the next field (auto-advance after a
  complete number, as Stripe does) carries no Tab report, so the picker does not
  follow it. Press or Tab into that field.
- While focus stays inside some frame, the picker stays open, also if focus moved to
  an unrelated frame by a means other than a press or Tab in a card field. Pressing
  the page, Escape, or a new card gesture closes or replaces it.
- Several card forms of one provider on a page: kept apart only for frames directly
  below the top page. Otherwise the duplicate rule refuses the fill.
- Nested frames: the offsets of frames below the top frame's child are measured when
  the picker opens. If a nested frame scrolls inside its parent while the picker is
  open, the picker stays where it was.
- Frames that run on `http:`, sandboxed frames without scripts, and frames Chrome gives
  no host access to are not reached.
- Providers that keep a field in a closed shadow root are reached only through the
  composed event path. Their focus checks rely on `document.activeElement`.

## Public release regression coverage

The worker tests cover a hostile frame, a cross-origin merchant with its own
expiry and code, a port mismatch, a same-origin top section, and a provider
without a number. The picker tests check the visible and accessible recipient
and reject missing disclosures. The proof script now expects a blank merchant
name field for a cross-origin provider.

## Historical checks for build 136, before the one-origin rule

Node (`node --test Tests/Chrome/*.test.mjs Tests/Safari/*.test.mjs`): 199 pass, 0 fail
(184 before this slice). New: `card-frames-background` (offsets summed along the focus
path; no picker without a single focus path; a bare focus without a Tab report refused;
a Tab report pairs only when focus landed in that frame, once; a Tab that left a frame of
another origin, or landed in another frame, refused; a pick fills the gesture frame, the
same-origin frames and the top section and never the hostile or wrapper frame; two
numbers refuse; a same-origin frame of another card form stays out when the top names the
section) and `card-frames-fields` (expiry formats `MM / YY`, `MM/YY` maxlength 5,
`MM / YYYY`; combined frame; frame modes refused in the top; top fills only the card
fields around the anchored frame and nothing when that section has its own number; GET,
cross-origin and typed text kept; `frame.js` sends only role and box after a trusted
press, Tab rules, the clobbered `form.hidden`). WebKit fixture `card-clobbered-hidden`.

Real Chrome 157 in the build VM, headless, driven by `Scripts/chrome-card-frames-proof.mjs`
with trusted DevTools input. Vault is the Debug build with `VAULT_UI_DEMO=1
VAULT_BRIDGE_DEMO=1` (public test card 4111 1111 1111 1111, 09/2028, CVC 123, holder
"Public Fixture"; public GitHub login). Four origins on one local HTTPS server:
`github.com` (checkout page, `card-frames.html`), `pay.example` (provider fields,
`hosted-field.html`), `wrap.example` (wrapper, `hosted-wrapper.html`), `evil.example`
(hostile frame with card-like fields). The picker counts as aligned when its left edge
is within 2 px of the field's and its top 6 px (±2) below the field.

| Page variant | Press (number / expiry / CVC) | Tab (number / expiry / CVC) | Script focus | One pick fills |
| --- | --- | --- | --- | --- |
| split frames | picker aligned ×3 | picker aligned ×3 | no picker ×3 | holder, number, `09 / 28`, CVC; hostile empty |
| combined frame (Stripe card element style) | aligned ×3 | aligned ×3 | none ×3 | holder, number, `09 / 28`, CVC; hostile empty |
| nested (wrapper of another origin) | aligned ×3 | aligned ×3 | none ×3 | holder, number, `09/28` (maxlength 5), CVC; hostile empty |
| split, page zoom 110% | aligned ×3 | aligned ×3 | none ×3 | all four; hostile empty |
| split, page zoom 75% | aligned ×3 | aligned ×3 | none ×3 | all four; hostile empty |

| Other check | Result |
| --- | --- |
| Overlay attack: user presses the number field; 800 ms later a `pointer-events:none` popover decoy covers the picker; the driver clicks the decoy's button over the first row | Nothing filled anywhere |
| Press in the hostile frame (another origin) and pick | Only the hostile frame's own fields filled; provider frames and the page's holder field untouched |
| Login on the same page (press username, pick GitHub) | Filled and submitted as before |
| Public Stripe test-mode demo, `stripe-payments-demo.appspot.com` (real `js.stripe.com` card Element) | Picker aligned under "Card number"; one pick filled number (16 digits), `09 / 28` and CVC in the Stripe frame; Stripe showed the Visa mark and accepted the values. Nothing was submitted. This run found the `form.hidden` clobbering above. |

Final run: 53 checks, 53 pass. The run's logs and captures were deleted with the release
cleanup; the proof script and fixtures in the repo reproduce them. Script focus here is the page focusing the provider's frame
element and the frame then focusing its field, as Stripe's `element.focus()` does; Chrome
moved focus into the field each time, and no picker opened. Light and dark captures of the
picker over a frame field (split, combined, nested, both zoom levels) were inspected: same
left edge as the field, 6 px below it, correct theme.

Not run: Safari (no frame support, see above), Braintree and Adyen live pages (no public
test page reachable that loads their hosted fields without an account).
