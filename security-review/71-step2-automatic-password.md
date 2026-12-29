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
| Displayed text | Every address in it, whole, and every statement such as "Signed in as admin". Text with `aria-hidden` counts: people see it |

- Text is read as lines on screen, from the position of each piece of text (`Range.getClientRects`)
  and not from the style of its element. `evil-` beside `user@example.com` is one other address,
  also when either is an inline-block or a flex item. So are `user@example.com` beside `.evil.com`
  and a masked address. A gap that is narrower than most word spaces, without a space in the page's
  text, still joins an address.
- Text for screen readers only (a clipped box of at most one pixel) is not displayed text. A
  `mailto:` link names a contact, not the account.
- The value of a visible field is part of its line. In "Username: [admin] Edit" the name is the
  field's value. What follows a field, a link, a button or another box is not part of the name.
- A statement starts a sentence, a line or a box, in English, Dutch and German. When the line
  ends there, the name is on the line below. The stated name must be the username. **Any other
  name is a conflict.** What does not name an account differs by form:

  | Form | Says nothing |
  | --- | --- |
  | "Signed in as", "You are logged in as" | A described role ("an administrator"), "someone" |
  | "Username:", "Account:", "User:" | An article or "your", and actions such as Edit, Change or Log out |
  | "Enter your password for", "... for the admin account", "Enter admin's password" | An article or "your", a purpose ("security", "verification"), and the website's own host |

  So "Signed in as security" and "Username: help" name accounts. "You must be signed in as admin"
  is not a statement.
- After "Signed in as" only, a person's name is no conflict when the username follows it directly
  in brackets, also when the name is a link ("Signed in as [Operations Team] (admin)"), or when the expected address stands right below it **in the same group**: the same
  parent element, never across a header, main, form or another section of the page. A label or a
  prompt states the username itself, so nothing excuses another one there.
- A username that is not an address can be an ordinary word. Without a statement it counts only
  when it stands alone on its line, maybe after a greeting or beside its initial, or when it is the
  whole text of an inline element in one of these places: "**admin**'s password", "Hi **admin**, enter
  your password", "Continue as **admin**", "password for your **admin** account". Everything that touches
  the element is part of the name, so **admin** beside "2" is another one. Advice and conditions do
  not count ("Ask **admin** for a new password"), nor does "Sign in to the **admin** panel". A greeting
  with another name, and other prose, say nothing.

An editable username field in the password form keeps its text exactly, also in another letter
case. Only the password is written.

## Once

The first step is used up before the form is submitted: `nextPassword` and the typed username are
cleared, and `recent` stays for the code step. It is also used up when the page had the password
and the fill then failed, or when the page gave no answer. A wrong password that
reloads or redraws the page finds nothing to continue. The attempt guard per document stays. Only
a new step 1 by the user permits another automatic password.

Safari's broker keeps the first step until a commit reaches it, and one native message can fail.
The background script therefore marks the tab as used in `storage.session` **before** it hands a
login to the page. The mark holds no account. It survives a failed commit, a reload and an unloaded
script. Only these remove it: an answer from the page that it got no password, a committed
username-only pick, a typed username that Vault has confirmed, or closing the tab.

A refusal before the page had the password (locked, `none`, another account, no account) keeps the
first step, so that the picker is narrowed. The worker answers `{filled: false}` without a message
and `inline.js` opens the picker without a second request.

## Accepted limits

- A page that shows no account opens the picker.
- Any other address in the page's text, such as a support address that is not a link, opens the
  picker. So does a hidden field with an account name and another value.
- Any form with one username field looks like a step 1 (note 70). Its username can then continue on
  a password page of the same origin that shows the same account.
- A prompt that names the website by a name that is not in its host opens the picker, because the
  name could be an account. Statements in other languages are not read; an address, a field and a
  name that stands alone still are.
- Text that a style sheet generates (`::before`, `::after`) is not read.
- Closed shadow roots and frames of another origin are not read.
- SSO on another origin is not followed.

## Tests

Node: `login-submit` and `fields` (signs, conflicts, spoofs), `login-flow` (both first steps, once),
`inline`, `inline-viewport` and `Tests/Safari/background` (quiet handoff). Swift:
`ChromeProtocolTests` and `SafariBrokerTests`. `LoginDetectionTests` checks the text rules in
WebKit with `step2-chip.html`.

Not tested here: the signed Mac app with Chrome, live Safari, and any real website.
