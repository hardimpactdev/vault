# Tags

An entry has one main folder and up to 32 overlapping tags. Add or remove tags in
its editor, or choose **Tags, fields and folder** in its detail menu. Tags appear
in lists and details on Mac, iPad and iPhone. The **Tags** list control selects
**Match any** or **Match all**. It combines with the current vault/folder, entry
type and text search. Filtering is in memory after unlock and clears on lock.
Restricted entries cannot contribute tags or match a selected tag filter.

Tags use one standard Bitwarden **hidden custom field**, named `vault.tags.v1`.
Its value is a JSON array of strings, for example `["Orbit","Laravel Cloud"]`.
The official SDK encrypts both the name and value with the entry's normal key.
The encrypted sync cache and encrypted offline queue are the only persistent
copies. There is no plaintext tag database, preference, log or server-side index.
Tags are not added to the AutoFill index or browser/native credential protocols.

Names are trimmed, Unicode-normalized and deduplicated case-insensitively using a
fixed locale. A name has at most 128 UTF-8 bytes and no control characters. A
valid marker is unique, hidden, unlinked, and at most 8 KB. Invalid/duplicate
markers are preserved unchanged and cannot be overwritten or removed through
an unrelated edit. The tag editor explains how to repair the field in Bitwarden.
Unknown versions remain ordinary opaque custom fields.

The representation needs no Vaultwarden extension or new cipher type. Other
Bitwarden clients see a hidden custom field and retain it as standard cipher
content. They do not get Vault's tag UI. A user can reveal or edit that field in
another client; deleting it removes this entry's tags. Hidden is a display hint,
not a separate access boundary. Tag names can be sensitive, so Vault treats them
like other decrypted custom fields and hides them behind existing permissions
and master-password checks. Another client's custom-field autofill rules still
apply; the reserved name is not a website field alias chosen by Vault.

Personal tags use the normal SDK write path, fresh revision checks and verified
responses. Offline tag edits work for the existing supported types: login,
secure note, card, identity and SSH key. Database offline editing stays excluded.
Repeated local edits coalesce; relaunch restores only encrypted pending changes.
Normal unlocked lists show local tags immediately. Confirmed server values remain
the source for AutoFill and the SSH agent until publication. Shared login/note tags use the checked online organization write path when collection
permissions allow editing and viewing contents. They never enter the offline queue.
Their tags change for all organization readers; read-only/hidden entries stay unchanged.

Conflict comparison treats tags as one complete set, separate from ordinary
custom fields. Choose local or server tags; both versions remain available until
resolution. No automatic union is performed: it could restore a deliberately
removed tag. Resolution copies the selected raw encrypted field objects, retaining
unknown metadata and the server's unrelated fields. The existing reviewed-server
snapshot, revision checks, recovery markers and uncertain-write protections apply.

Source checks (2026-10-13):
- [Bitwarden SDK field model and encryption](https://github.com/bitwarden/sdk-internal/blob/eb9e208b4612c8e8db243a763d199d028c2639e5/crates/bitwarden-vault/src/cipher/field.rs):
  `Field` has encrypted name/value; hidden type is 1; `FieldView` encrypts both.
- [Vaultwarden cipher API](https://github.com/dani-garcia/vaultwarden/blob/64895524e481492130061b95aa4433118f6b1c59/src/api/core/ciphers.rs):
  the standard fields array is accepted and stored as cipher data.

Mocked SDK/API tests cover persistence, normalization, protected filtering,
offline coalescing/relaunch/publication and independent conflict choices.
Physical cross-device edits and a round trip through another Bitwarden
client remain acceptance checks. Bulk tag management is described below.

## Manage tags

Open **Tags → Manage tags** to rename, merge or delete a tag, or assign a tag to
several entries. Every operation opens a preview with each affected entry and
its before/after tags. **Apply** is the first action that saves anything. Deleting
a tag keeps the entries and their folders. Rename changes spelling (including
capitalization); use Merge to combine with a different existing tag. Merge keeps
one copy on entries that already have both tags. Bulk assignment keeps other tags.

The preview covers active, viewable entries across the vault, independent of the
current list filter. Read-only entries, unsupported shared types, shared entries
when offline, and conflicting drafts are listed as unchanged. Protected entries that cannot currently be revealed are excluded.
Malformed tag markers are preserved. No-op assignments do not rewrite fields.
Eligible shared logins and notes save online with fresh collection permissions.
Database and reprompt offline limits are unchanged.

The preview stays in memory and is bound to the current unlock session, entry
revision, properties, and pending-draft edit version. Vault checks every affected
entry before starting, then checks each again before saving. A changed preview
must be reviewed again. Ordinary online revision checks and encrypted offline
queue/coalescing handle each entry; reconnect conflicts use the tag-set comparison.

A batch is not a server transaction. It stops at the first failed or uncertain
save and reports confirmed saves per entry. Earlier saves remain. Sync/review
before retrying the remaining entries; Vault does not replay the batch. Closing
or backgrounding the preview cancels further work; an in-flight write retains
normal recovery protections. Locking hides and dismisses the preview.
