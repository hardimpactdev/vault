# Tag management — 2026-10-13

Builds on [encrypted tags](32-encrypted-tags.md); the accepted standard hidden
custom field remains visible as a custom field in other Bitwarden clients.

- Preview is read-only and memory-only. It shows before/after tag sets, skipped
  entries and the fact that each entry is saved separately. No background bulk
  operation, plaintext batch file or new server metadata is introduced.
- Only viewable, revealable active entries enter the preview. Shared/read-only
  entries cannot change. Conflicted or uncertain pending drafts are not edited.
  Malformed markers stay intact. Existing per-entry permission checks still apply.
- Before applying, all affected entries must match the captured unlock generation,
  revision, custom fields, folder, favorite and pending edit version. The same
  checks run again for each entry. Online saves additionally fetch/check the
  server revision; offline saves retain the original encrypted conflict baseline.
- Existing SDK-encrypted property writes preserve unrelated fields and the main
  folder. Rename/merge/remove never delete an entry. Other clients' edits and
  protected/offline restrictions use the existing write/recovery paths.
- Failure stops the batch. Completed writes are not rolled back or silently
  retried. Uncertain writes keep existing recovery/lock behavior. The result
  distinguishes confirmed saves from entries needing review. A fresh preview is
  required to resume; there is no persisted batch to restart after relaunch.
- UI hides on inactivity and dismisses on lock/background. Cancellation stops
  subsequent entries; an in-flight request can still have reached the server and
  therefore keeps the existing uncertain-write handling.

SDK/mock tests cover encrypted coalescing/relaunch/publication, delete-preserves-
entries, stale previews, locked sessions, protected/read-only entries, partial
online failure, uncertain writes and offline conflict resolution. Cross-device
acceptance remains a separate check on disposable entries.
