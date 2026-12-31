# Connected apps on Mac

## Pairing

Unlock Vault and open **Settings → Connected apps → Add app**. Start pairing
in the client within 60 seconds. Cancel, leaving Settings or locking Vault
closes the window. An unpaired caller outside the window gets no prompt,
account information or lock status.

Check the signing identifier, Team ID, signature category, client kind and
permissions in Vault. Treat the display name as a label supplied by the
requester. Choose **Pair** and verify with Touch ID or the master password.
A successful reply has status `paired`. Discover the endpoint again after
pairing or changing access.

| Tier | Access |
| --- | --- |
| Standard picker | A regular desktop app can request one login or database through Vault's picker. |
| Server | An independently signed native tool can request the same picker, optionally with a local item link. |
| Scoped metadata | Reserved. Pairing never grants metadata access. |
| Trusted browser | Built-in Conn only. Exact HTTPS login matches, databases, one-time releases and verified passkey ceremonies. |

Conn starts off and preserves its existing opt-in. The [Conn protocol](security-review/62-mac-host-and-passkey-flow.md)
and `--conn-bridge` remain available. Generic clients use XPC only.

## Direct release for built-in Conn

While Vault is unlocked, built-in Conn receives a requested website `username`,
`password` or `otp` (`login-credential`) or a database connection
(`database-credential`) without a **Share once** prompt. Turning on
**Settings → Connected apps → Conn** is the consent. Turning it off ends
pending requests at once.

Only the compiled Conn entry qualifies: unpaired, with Conn's ID and the
trusted browser tier, on a live connection whose signature Vault verified.
Every other app keeps its prompt. Paired apps and servers always need the
picker and **Share once**.

Vault skips only the prompt. For each request it still checks:

- the running process, its signature, the grant and the capability for that field
- the exact HTTPS site, or a database entry with its connection details
- that the entry is viewable and needs no master-password reprompt
- the account, unlocked session, entry revision and synced data, again at delivery

A one-time code with less than three seconds left waits for the next one.
A lock, revocation, account or entry change, disconnect or timeout during
the wait cancels the request. Newly synced data found after the wait does too.

If Vault is locked, a request without `allowUnlock: true` returns `locked` and
shows nothing. With it, the user unlocks with Touch ID or the master password.
Vault waits for the initial sync and releases without a second prompt. A
release never restarts the idle timer.

## XPC version 1

1. Connect to the per-user Mach service `group.com.nckrtl.vault.connected-apps`.
   Pin team `9SVJ4SYB9B`, signing identifier `com.nckrtl.vault.mac` and the
   production validation categories on both sessions before activation.
   Sandbox access to the service must already be authorized by macOS.
   The sandboxed LaunchAgent holds only the desktop endpoint. Publication
   requires Vault's exact signed executable and code-directory hash.
2. Send a Codable discovery query with `version: Int = 1`, `endpoint: XPCEndpoint? = nil`,
   `teamIdentifier: String?` and `signingIdentifier: String?`. Supply both
   identifiers for a generic client. Conn can omit them. Use the optional
   endpoint in the reply. A missing endpoint or disconnect ends the call.
3. Open one fresh endpoint session per operation. Install an incoming handler
   before activation. Send a one-way Codable frame with `payload: Data`
   containing up to 64 KiB of UTF-8 JSON. Answer the empty dictionary challenge
   with an empty Codable struct. Vault uses the kernel connection for identity.
   Receive one result frame and close. Disconnect or a second call on the same
   session cancels the request.

Every request has `version` 1 and a fresh UUID `id`. Example pairing request

```json
{"version":1,"id":"bcb38560-0edd-4fe7-a8c7-8bf2b96aa4f4","kind":"pair","mode":"pair","signingIdentifier":"org.example.client","teamIdentifier":"ABCD123456","displayName":"Example Tools","clientKind":"server"}
```

Use `app` or `server` for `clientKind`. The identifiers must match the sender.
The display name is limited to 64 UTF-8 bytes. Vault selects the permissions.

## Picking an item

```json
{"version":1,"id":"c09fba92-2159-4ad0-87d7-77088e666ef0","kind":"login","mode":"pick-login","fields":["username","otp"],"context":"Example workspace"}
{"version":1,"id":"d5c820b0-b338-49d5-837e-3837c5e37a11","kind":"database","mode":"pick-database"}
```

- Login fields are a nonempty subset of `username`, `password` and `otp`.
  Omit `fields` for username and password. Status `ok` includes the request
  ID and `credential` with `mode` equal to `pick-login` and just the approved
  values. A current OTP is returned as `code`. Seeds stay in Vault.
- A database reply has `pickedDatabase` with driver, host, port, database,
  username, password and TLS mode. SSH credentials and agent paths stay private.
- `context` is optional, at most 128 UTF-8 bytes. Vault labels it unverified.
  It cannot filter the vault or establish a browser origin. Do not send secrets.
- The user unlocks inside Vault if necessary, searches locally, chooses one
  eligible item and confirms **Share once**. Hidden secrets, deleted items
  and items requiring a master-password reprompt are excluded.
- For a server, the user may turn on **Link this item** when sharing. Only
  then does Vault return a random `clientItemRef`. Pass it back on a picker
  request to restrict the local choices. Links live in memory until Vault
  quits or access changes. Every use still needs selection and approval.
- Generic clients receive no counts, lists, item IDs, raw-ID lookups,
  passkeys or SSH keys. Unsupported operations return `unauthorized`.
  A refusal or expiry ends the request without credentials. A throttled
  request returns `rate-limited`.

## Conditional passkey sign-in (Conn)

Conn adds `"conditional": true` to a `passkey-get` request when a page calls
`navigator.credentials.get()` with conditional mediation. The other fields are
those of an explicit request; see [the Conn passkey bridge](security-review/65-conn-bridge-passkeys.md).

```json
{"version":1,"id":"5f0c2c1e-6a43-4a55-9a53-0a4f4f0f7c11","kind":"passkey","mode":"passkey-get","url":"https://example.com/login","options":"{\"publicKey\":{…}}","conditional":true}
```

- `conditional` is an optional JSON boolean. Any other type, including `null`,
  and `true` on `passkey-create` refuse the request. Omitted and `false` mean an
  explicit ceremony.
- A locked Vault, no matching passkey and a failed lookup end with status
  `error` and `NotAllowedError`. Vault shows no window, never asks to unlock and
  adds nothing to Recent access. All three replies carry the same message. A
  disabled or unauthorized caller is still recorded as denied.
- A match opens Vault's panel at `anchor` without taking the keyboard. With one
  match and Touch ID available, the panel asks for Touch ID at once. Otherwise
  the identities wait for a click.
- If that first Touch ID fails, is cancelled or becomes unavailable, the panel
  returns to the identities. The master password appears, and takes the keyboard,
  only after the user clicks an identity or **Use master password**. Closing the
  panel returns the keyboard to Conn.
- Every sign-in needs fresh Touch ID or the master password, also with
  `userVerification: "discouraged"`.
- Conn closes the connection to cancel, for example when the page navigates.
  It should keep the page's promise pending after `NotAllowedError`, so that a
  site cannot learn whether Vault is locked or has a passkey.

## Security and revocation

The kernel checks the exact team, signing identifier and validation category
on each request. Vault checks the live same-user audit token again after the
challenge, preflighting the signing identifier before Security validation.
Generic interpreters, scripts, unsigned and ad-hoc code are ineligible.
Production pairings require Hardened Runtime and Developer ID or App Store
validation. Only Debug can pair development code. Conn and desktop apps must
be regular, fully launched GUI processes.

Vault stores registrations in its own standard defaults, outside the App
Group. Each grant pins the category and the canonical server, account ID,
normalized email and login epoch. A normal lock cancels pending requests.
Sign-out, remote revocation or account replacement clears the pairings.
Disable and re-enable rotate the authorization UUID. Remove revokes the grant.

Pairing and picker prompts expire in 30 seconds. Vault allows one outstanding
prompt and three prompts per rolling minute per signer, ten per minute across
all pairings and pickers. Three consecutive denials start a five-minute
cooldown. API traffic never restarts the idle timer. Before release Vault
rechecks the connection, grant, unlocked session, revision and eligibility.
Recent access stores the operation, outcome, time and a local client ID for
generic clients. Names, destinations, commands and credential values stay out.
