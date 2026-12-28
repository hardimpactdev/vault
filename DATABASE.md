# Database items and organizations

Vault displays a secure note as **Database** when its SDK-decrypted custom fields
match schema 1. The internal type key is lowercase `database`. The server cipher
still has Bitwarden's numeric `type: 2` and `secureNote: {"type": 0}`; this is not a
new server cipher type. Standard Bitwarden clients see a secure note with custom fields.

| Encrypted field name | Value | Custom field type |
| --- | --- | --- |
| `vault.schema` | `1` | Text |
| `type` | `database` | Text |
| `driver` | `mysql` or `postgresql` | Text |
| `host` | Hostname or IP, without credentials, URL path or query | Text |
| `port` | Integer 1–65535 | Text |
| `database` | Database name | Text |
| `username` | Database user | Text |
| `password` | Database password | **Hidden** |
| `tls` | `disabled`, `required`, `verify-ca`, or `verify-full` | Text |

Field names and values are encrypted by the official SDK. All fields above are
required. Reserved field names must be unique. Unknown versions, invalid values,
wrong field types and incomplete SSH settings fall back to the ordinary secure
note editor, which preserves the original fields.
Extra custom fields are retained and shown separately. Recognized schema fields
are shown once in Database details. Passwords are masked; tapping a database
field copies it to the local clipboard for 60 seconds. Search includes only
name, type, driver, host, database and username. Database hosts never request favicons.

Vault creates and edits personal Database entries (Databases › +, or Edit on an
entry). Shared Database entries stay read-only. Vault does not create organizations or
invite members. A server-side tool can publish
entries into an organization collection.

## SSH

A Database entry may add three optional text fields: `ssh.host` (an `~/.ssh/config`
alias or address), `ssh.port` (default 22) and `ssh.user`. Any SSH field requires a
nonempty `ssh.host`. Omit unused SSH fields. `host` and `port` are then
the database as the SSH server reaches it, usually `127.0.0.1`. Values that start with
`-` or contain whitespace make the entry invalid, because they reach `ssh` as
arguments. Conn opens the tunnel with this Mac's `ssh` and Vault's SSH agent, so the
SSH key stays in Vault: a locked Vault asks for Touch ID, an unlocked one signs.
The Conn bridge returns the agent socket with entries that use SSH.

## Conn

Turn on **Settings → Connected apps → Conn** on Mac. Release accepts
the production app `dev.hardimpact.conn` signed by team `9SVJ4SYB9B`. Only Debug
also accepts the team's development runtime. The Chrome relay refuses Conn requests.

- `list-database` returns the connection details without a password.
- `database-credential` requires **Share once** in Vault for each call. Check
  the entry, host, port, database and username before approving.
- Only viewable entries without a master-password reprompt qualify. Vault
  checks the entry and session again at approval. Locking, cancelling or
  turning off Conn access ends the request.
- `allowUnlock` permits an unlock attempt. Unlocking does not approve the
  release. Reading credentials does not restart the idle timer.

Conn keeps no copy: it stores the entry ID and fetches the credentials for every
database call.

## Organization access

The encrypted sync cache includes profile memberships, encrypted organization
keys and encrypted collection names. Only enabled, confirmed memberships load.
Each organization is decrypted with a temporary SDK client and independent key
store. A missing or corrupt key does not block personal or other shared vaults.
No organization keys are installed in the long-lived personal editing client.
The temporary client is discarded after each read, avoiding stale keys when the
SDK receives an empty membership list. Offline access uses the last synced membership;
server revocation takes effect after a successful sync.

Vault uses the server's aggregated per-cipher `viewPassword` permission. Missing
permissions on shared items fail closed. Restricted items retain their name,
username and websites but omit passwords, OTP seeds, notes, custom fields,
card/identity contents and attachments from the app view model. They are excluded
from Chrome and native AutoFill. Collection read-only, hide-password and manage
flags are also decoded.

In the main app, confirmed members can create and edit shared logins and
ordinary secure notes online. Vault refreshes access before saving. An existing
item must allow editing and password viewing, have an item key, and require no
master-password reprompt. Its collections must grant both write access and
password visibility. Different collections may grant each permission. For a
new item, the selected collection must grant both. Management rights alone
do not grant either permission.

Vault does not queue shared edits offline, transfer ownership or change an
existing item's collections. Other shared item types remain read-only. Browser
and AutoFill password saves only update personal logins.

Shared passwords and OTPs can fill when permitted. Database entries cannot fill
website login fields. Members who can view secrets can preview and copy shared
attachments, even in read-only collections. Shared attachment writes and shared
passkeys remain unsupported. Lock clears decrypted items and organization/collection metadata. No decrypted
Database model or connection is written to disk.

API source checks: Vaultwarden `src/db/models/cipher.rs` (`edit`, `viewPassword`,
`permissions`), `collection.rs` (collection flags), and `organization.rs` (membership
status/key); Bitwarden SDK `client/encryption_settings.rs::set_org_keys` and the
Swift `initializeOrgCrypto` / `collections().decrypt` bindings.

## Overlapping tags

Folders remain one main home per entry. Tags are overlapping labels stored in the
SDK-encrypted hidden custom field `vault.tags.v1`; this also works on Database
entries without changing their `type` marker or connection fields. Filtering runs
in memory after unlock. Database offline writes remain unsupported. See
[TAGS.md](TAGS.md) for the format, limits, compatibility and conflict policy.
