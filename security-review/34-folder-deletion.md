# Folder deletion — 2026-10-13

## Scope and review

The memory-only preview lists every cached folder member, including Trash, and
its destination. No folder is the default. Trash is an explicit second choice;
the notice explains server retention. No hard-delete endpoint is used. Tags,
attachments, passkeys and opaque cipher fields are preserved.

Membership comes from the full encrypted cache, not a filtered or searchable UI
list. Hidden/unsupported/shared/reprompt entries block the batch. Existing drafts
that belong to, leave or enter the folder must sync or be resolved first. No
member is silently skipped. Entries already in Trash stay there. The preview
captures the unlock generation, encrypted folder name and complete encrypted
entry snapshots. Apply rechecks local membership, snapshots and pending edits
under the existing cross-process recovery lease before saving the job.

## Durable work and conflicts

Folder jobs share the existing atomic, protected, bounded pending-change file,
account/server/key binding and write-recovery lease. Only SDK-encrypted names,
source ciphers, property payloads and coordination metadata are stored. Names,
passwords and tags are not persisted in plaintext. A job upgrades this file's
schema to version 2. New code reads versions 1 and 2; older builds reject version
2 and preserve it, instead of silently dropping an unfamiliar job. Sync or discard
all pending changes before installing an older build.

A full sync precedes publication. Full membership, the encrypted folder name,
permissions, revisions and complete entry ciphertext must still match the
preview or a confirmed step. No-folder writes use EntryProperties' SDK payload
and revision-checked update path. Trash uses the existing checked Trash API.
The shared queued/conflict/uncertain states and recovery marker apply per step.
After each write, a full sync verifies the exact expected entry content and
state before progress is recorded. The folder is deleted last, after another
full membership check. Its absence and every member's retained content are then
verified. AutoFill/SSH keep confirmed server data until publication; Trash writes
revoke the Safari session and refresh the suggestion index.

A conflict stops remaining writes and preserves confirmed progress. Pending
changes lists per-entry status and offers Stop remaining changes. The user must
sync and make a new preview to approve the remaining work. It never rebases a
batch automatically. After network loss, cancellation or cache failure following
a submitted write, Vault locks and requires online recovery. Exact ciphertext
and requested state can confirm a lost reply; otherwise the uncertain request
is never automatically resent. The same rule covers folder DELETE. Removing a
job cannot undo committed work and is blocked until write recovery has synced.
Sign-out and account switching also recognize job-only pending files.

## Server limits

Reviewed Vaultwarden folders.rs at commit
`64895524e481492130061b95aa4433118f6b1c59`:
https://github.com/dani-garcia/vaultwarden/blob/64895524e481492130061b95aa4433118f6b1c59/src/api/core/folders.rs

Folder DELETE removes the folder and its membership links, retaining entries.
It has no revision or membership precondition. The Trash endpoint also lacks a
conditional revision parameter. A concurrent client can change membership or an
entry between the last read and either request. In particular, an entry newly
assigned during that final gap can be unfiled without appearing in the preview.
Client-side checks cannot eliminate that server race. Cipher property updates
carry lastKnownRevisionDate, subject to the server's existing timestamp limits.
The batch is not atomic: partial completion is expected and reported, never
rolled back. Do not describe this feature as a server transaction.

## Validation

SDK/mock tests cover retained ciphertext, default unfiling, explicit Trash,
offline persistence/relaunch, pending-only storage, stale local/server previews,
new membership, renamed folders, protected entries, empty folders, partial
completion, uncertain no-replay and lost member/folder replies. Public fixtures
capture light and dark layouts on Mac, iPhone and iPad. Physical acceptance
checks remain.
