# 71 — Automatic password on step 2

On a login with separate username and password steps, Vault fills and submits the password step
by itself when it is certain which login is meant. In every other case the narrowed password
picker of [note 70](70-step1-username.md) opens. Replaces the page check of finding
[14](14-password-continuation-skips-editable-usernames.md).

## When it fills

All of these must hold:

- Vault is already unlocked. The request has `allowUnlock: false` and never asks for Touch ID.
- Step 1 was a Vault pick that filled only a username, or a username the user typed and
  submitted (note 70). Same tab, same exact HTTPS origin, at most five minutes ago.
- **Exactly one** login of this exact host has that username, and it has a password.
- The page shows that account, and no other.
- `form-policy.js` and `submit-guard.js` accept the form, as for every fill.

Submission is that of `auto-submit.js`. An ambiguous button leaves the form filled.

## One login

`InlineLoginSearch.automaticPassword` is the one rule for both hosts. It counts every login of
the exact host that is not deleted, can be viewed and has no master-password prompt. The username
is compared without surrounding whitespace and letter case. **A login without a password counts
too**: a second login with the username means that the user must choose. A pick must be the one
login that is found. Related-domain logins are never counted and never filled.

- Chrome sends `automatic-login` with `recentItemID` or `usernameHint`, never both and never
  neither. `automatic-code` still needs `recentItemID` and refuses `usernameHint`.
- Safari's `continue` takes the username from the broker's own memory. The background script never
  has it.
- Both answer `none`, without a reason, when no login qualifies.
- Chrome's worker checks the answer against the first step, and that this first step is still the
  active one. The page's script gets the credential only for the fill, as in every fill.

## The account on the page

`fill-plan.js` collects every sign of an account on the page. It needs at least one sign of the
expected account and none of another:

| Sign | Read from |
| --- | --- |
| Visible username input | Its value, also when editable, read-only or disabled. An empty one is a conflict |
| Hidden or `aria-hidden` input | An `email` type, a `username` or `email` autocomplete token, or a name or id that ends in an account word (`user[email]`, `hiddenEmail`, `identifier`). An empty one says nothing |
| `data-email`, `data-identifier` | The attribute of a displayed element |
| Displayed text | Every address in it, whole. Text with `aria-hidden` counts: people see it |

- Text is read as a line on screen (`innerText`), so `evil-` and `user@example.com` in two
  elements are one other address. `user@example.com.evil.com` and a masked address are others too.
- A `mailto:` link names a contact, not the account.
- A username that is not an address can be an ordinary word. It counts only when it is the whole
  text of an element and stands alone on its line. Such text is never a conflict.

## Once

The first step is used up before the form is submitted: `nextPassword` and the typed username are
cleared, and `recent` stays for the code step. It is also used up when the page had the password
and the fill then failed, or when the page was gone before it could answer. A wrong password that
reloads or redraws the page finds nothing to continue. The attempt guard per document stays. Only
a new step 1 by the user permits another automatic password.

A refusal before the page had the password (locked, `none`, another account, no account) keeps the
first step, so that the picker is narrowed. The worker answers `{filled: false}` without a message
and `inline.js` opens the picker without a second request.

## Accepted limits

- A page that shows no account opens the picker.
- Any other address in the page's text, such as a support address that is not a link, opens the
  picker. So does a hidden field with an account name and another value.
- Any form with one username field looks like a step 1 (note 70). Its username can then continue on
  a password page of the same origin that shows the same account.
- Closed shadow roots and frames of another origin are not read.
- SSO on another origin is not followed.

## Tests

Node: `login-submit` and `fields` (signs, conflicts, spoofs), `login-flow` (both first steps, once),
`inline`, `inline-viewport` and `Tests/Safari/background` (quiet handoff). Swift:
`ChromeProtocolTests` and `SafariBrokerTests`. `LoginDetectionTests` checks the text rules in
WebKit with `step2-chip.html`.

Not tested here: the signed Mac app with Chrome, live Safari, and any real website.
