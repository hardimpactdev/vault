# 59 — Sync integrity (review V9–V13 and Low items)

2026-11-10. Covers findings V9–V13 and six Low items from the 2026-11-10 review. All cryptography still goes through the
pinned Bitwarden SDK. Every server write is still marked before it is sent, an
uncertain write is never resent automatically, and generation checks still follow
every await. Review 17 added optional key and folder version IDs to the
pending file. The encrypted cache format is unchanged.

## Behaviour

**V9 — offline queue across a master password or KDF change.**
Updated after Review 17. Login and unlock take the write lease and check
the server and account before reading a queue. The SDK checks each draft,
reviewed server copy and folder operation separately. If any change opens,
Vault can adopt the new wrapper. It keeps the original ciphertext. A damaged
server comparison sends a readable draft back to conflict review. A broken
folder member stops that job before any writes.

New queues keep the SDK's user key ID when available. Vault reports a key
rotation only when no change opens and the previous and current key IDs
differ. A malformed payload alone cannot establish rotation. A queue from
another account still blocks sign-in.

**V10 — review flags follow the recovery marker.** The password, SSH, attachment
and registration review flags are cleared on every unlock or login that finds no
`write-needs-sync` marker, and again at each guarded entry point
(`needsReview`). This covers the case where the AutoFill extension finished the
recovery sync first. A guarded save that is still blocked now sets an error the
UI shows. Before, an SSH save returned `false` and a registration returned `nil`
with no message.

**V11 — a deleted folder no longer stalls the queue.** In the replay loop, a 403 or
404 from the folder check, or an invalid folder, marks only that change
`.conflict`, and the loop goes on with the rest. Keep-as-new drops a folder ID
that the last sync no longer lists, so the copy can sync.

**V12 — online saves rebase on the cache file.** `confirmedCache(base:merge:)`
runs under the lease. It reads the file and, if another process saved a newer cache
for the same account key, merges the confirmed server reply into that copy instead
of the in-memory snapshot. Per-entry master-password grants are then dropped. A file
for a different key or KDF is not rebased; the save reports it and asks for a sync.
`saveLogin`, `saveRecord`, `saveProperties`, `saveSSHKey`, `saveCode`,
`saveFolder`, `changeAttachment` and `duplicateEntry` all use this one helper.

**V13 — TablePlus TLS.** TablePlus stores TLS as `tLSMode`. That is an undocumented
index into each driver's own menu, and the order differs per driver, so Vault does
not map it. Direct connections to hosts that are not local or private now get
`required`, the same rule as `DatabaseURL.parse` (`isLocalOrPrivate`, now shared).
Loopback, private-network and SSH-tunnelled connections stay `disabled`.

**Low items.**
- An `.uncertain` offline change that a recovery sync cannot match becomes
  `.conflict`. Compare and keep-as-new then apply. Nothing is resent unless the user
  picks keep-as-new.
- All `SyncResponse` decodes in `VaultSession` go through one detached helper,
  `decodeSync`. This covers Trash, folder deletion, shared saves (which now return
  the decoded response with the snapshot) and the old-cipher map in `sync`.
- `unlock` sets `unlockOwner` only after it really starts. A failed unlock restores
  the previous owner, or clears it when the session is locked. `login` clears it.
  A late `cancelUnlock` of a failed request can no longer lock another session.
- The cache read log keeps the error domain and code public; the underlying error
  and the path are private.
- The attachment upload goes through `BoundedHTTP`. Its reply is capped at
  `VaultAPI.responseLimit` (4 MiB), like other non-sync responses. `close()`
  still cancels it.

**Pending changes.** Vault shows the kind, state, IDs and reason for each
isolated change. The confirmation holds metadata and a digest of that record.
Under the write lease, Vault checks the account, reads the queue again and
confirms the record still matches and remains isolated. Discard removes only
that change. Sign-out still requires an empty queue.

## Tests

Each test fails on `main` 003f25d and passes on this branch.

- `OfflineEditingTests.testMasterPasswordChangeKeepsQueueAfterSDKProofAndPublishes`:
  the wrapped key comes from the SDK's `makeUpdatePassword`; the ciphertext is kept
  byte for byte, and the change publishes once.
- `OfflineEditingTests.testRotatedAccountKeyRefusesQueueAndCanBeDiscardedOnline`:
  an account from `makeRegisterKeys` (a new user key). Nothing is written, there is
  no sync failure, and discard works online.
- `OfflineEditingTests.testReviewFlagFollowsMarkerClearedByAnotherProcess` (V10).
- `OfflineEditingTests.testDeletedServerFolderMarksOnlyThatChangeAsConflict` (V11).
- `OfflineEditingTests.testOnlineSaveKeepsNewerCacheWrittenByAnotherProcess` (V12).
- `OfflineEditingTests.testUnconfirmedWriteIsNotRetriedEvenWhenServerHasNoCopy`,
  updated: the change becomes `.conflict`, is not resent, and keep-as-new sends it
  once.
- `UnlockRequestTests.testFailedRequestUnlockCannotLockTheExistingSession`.
- `TablePlusImportTests.testRemoteDirectConnectionsRequireTLS`.
- `AttachmentTests.testUploadResponseBodyIsBounded`.
- `SyncIntegritySourceTests` (Mac): there is one `SyncResponse` decode and it is
  detached; the log fields are private.

## Limits

- The login path has no test of its own, because `login` writes the Keychain. Login
  and unlock share `checkPendingKey`; the unlock tests use it with SDK-made keys.
- Older queues may have no user key ID. When no record opens, Vault reports
  the decryption failure without claiming the key changed.
- The review-flag error branches have no test of their own while the marker is set.
  An uncertain write locks the session, so that state is hard to reach.
- The source test counts decode calls; it does not prove that no other full-sync
  parsing (`EncryptedVault.response()`) runs on the main actor. Some of it still does,
  for example in folder-deletion membership checks and in `editRevision`.
- V12 rebases on the file. It does not sync first, so entries changed on the server
  since the file was written stay stale until the next sync.

## Earlier results this changes

- **22**: the "Fixed" result now covers Trash, folder deletion and shared saves too.
- **27**: the review flags no longer depend on this process clearing the marker.
- **41 (H-1)**: unchanged; an uncertain write still locks. Uncertain offline
  changes now go to conflict review instead of being discard-only.
- **35**: shared saves still compare with the file before writing; their sync
  decode is now detached.
- **Pending-queue account binding** (note 34 and the offline-editing notes): "another
  account key" is no longer a reason to block. A different account still is.
