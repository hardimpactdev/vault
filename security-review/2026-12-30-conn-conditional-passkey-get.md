# Conditional passkey sign-in for Conn

Conn can ask for a passkey when a page uses conditional mediation. A page load
starts this request, so nobody has acted yet. It extends the explicit ceremony in
[65-conn-bridge-passkeys.md](65-conn-bridge-passkeys.md) and follows the passive
rules in [quiet-passkey-signin.md](quiet-passkey-signin.md).

## Request

`VaultPasskeyRequest` has an optional boolean `conditional`. The relay and the
app both refuse it when it is not a boolean, when it is `null`, and when it is
`true` on `passkey-create`. Unknown fields are still refused. Omitted and `false`
keep the explicit ceremony.

The flag only takes abilities away: the request cannot unlock Vault or open
with the keyboard. It changes no check of the caller, the origin or the RP ID.

## Risks and controls

| Risk | Control |
| --- | --- |
| A page load opens an unlock prompt | A conditional request never unlocks. This also holds when Vault locks while the request waits for other work. |
| A page load signs silently | `PasskeyCeremonyPolicy.trustedBrowserApp` still requires fresh Touch ID or the master password for every sign-in, also with `userVerification: "discouraged"`. |
| A page load leads to a password prompt | Touch ID that started by itself never falls back to the password. Failure, cancellation, expiry and a missing sensor return to the identities. Only a click on an identity or **Use master password** can show the password field. |
| The panel takes typed text meant for the page | The panel opens without the keyboard. It takes the keyboard only for a password the user chose, and returns it on close. A click can also make the panel key. |
| A site learns whether Vault is locked or has a passkey | Vault gives Conn one error name and message for a locked Vault, no match and a failed lookup. |
| Page loads fill Recent access | A request that showed no panel records nothing. A disabled or unauthorized caller still records a denial. A request that showed its panel records its result. |

The existing checks still apply before anything signs: the app capability,
`authorizationGeneration`, the reviewed item, the 60-second verification
limit and a visible panel. A disconnect, a second frame, a lock, a revocation and
the request timeout close the panel. A Touch ID result that arrives later signs
nothing.

## Limits

- Reply timing can still differ between a locked Vault and a lookup. Conn should
  not pass the refusal to the page.
- A page can open the panel when Vault is unlocked and has a match, as in Chrome.
  The panel names the site, and the user must still verify.
- A process that already controls Conn can send this request. It gains nothing
  over an explicit request.

## Tests

`MacTests/ConnPasskeyRequestTests.swift` covers the request format.
`MacTests/ConnPasskeyCeremonyTests.swift` covers the silent endings, history, the panel's
place and keyboard use, each way Touch ID can end, the password after a click,
and cancellation. The tests use public fixtures and a stand-in for Touch ID. They
do not cover a real Touch ID sensor, a live Conn build or a live site.
