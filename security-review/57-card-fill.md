# 57 — Payment card filling (build 132, Chrome 0.25.0, Safari 0.19.0)

## Chrome behavior

- The shared detector recognises card fields from `cc-*` autocomplete tokens, or
  from explicit names and labels (card number, cardholder, CVC/CVV, card expiry).
  Generic month, year, expiry and "security code" fields count only when the same
  form or section has a card number field. Gift, promo, loyalty and similar fields
  are excluded. A card field is never a username, password or verification code,
  so a masked CVC does not make a login form ambiguous.
- Rebased onto build 132. Detection now also covers common
  unlabelled checkout names (`cardnumber`, `ccnum`, `card-number`, `cardholdername`,
  `exp-date`, `expdate`, `cardExpiry`, `cvc`, `cvv2`, `securityCode`), split
  `cc-given-name`/`cc-family-name` fields, and MM/YY selects named only by their first
  option. `cid` is a weak hint, because it is often a customer or campaign id. ID,
  SIM, insurance, health, passport, student and transit card numbers are excluded.
  A combined expiry field also reads its format from its visible label.
- Pressing or tabbing into a card input opens the inline picker in `card` mode. The worker asks the
  app for `list-card`; the app returns every eligible card: personal or shared,
  viewable, not deleted, no master-password reprompt, with a number. Rows show the
  name and `Brand · •••• last4 · MM/YY`. The full number, holder and security code
  leave the app only after the user picks a row for that exact request.
- Cards carry no website, so no recent-login hint ranks or selects them, and no
  request fills a card automatically. The toolbar, "Fill card with Vault" context
  item and Command-Shift-L on a card form open the app's chooser.
- Filling checks the same document, URL and form-action rules as logins. GET forms
  and cross-origin actions are refused. Text fields that already hold another value
  are left alone. A number split across several fields is refused. Expiry selects
  match by month number or name and by two- or four-digit year; a combined expiry
  field follows its placeholder (`MM / YY`, `MM/YYYY`) and maxlength.
- A card fill never creates a submission capability. The Chrome worker also refuses to
  submit in card mode, even if a field script reported a submit plan.
- Safari inline cards are disabled on all platforms. See [58](58-picker-hardening.md).

## Limits

- Card fields inside cross-origin iframes (Stripe Elements, Adyen, Braintree hosted
  fields) are reached in Chrome since build 136 / Chrome 0.27.0; see
  [64](64-card-fill-in-provider-frames.md). Safari still does not reach them.
  Chrome fills only the disclosed HTTPS origin.
- No card save prompt yet. iOS/macOS system AutoFill for cards is out of scope.

## Historical tests for build 132

- Real-DOM fixtures (`card-checkout`, `card-labels`, `card-unlabelled`, `card-combined`)
  plus a table of real-world field names in `LoginDetectionTests`:
  classification, values, events, selects, site formatting, refusals, no submit,
  weak hints without a card number, and the inline picker opening in card mode.
- Node: field fill and refusals, Chrome worker card flow, Safari worker card flow.
- Swift: protocol eligibility and masking, Mac controller list/select over the
  real framing, Safari broker list/select/commit.
