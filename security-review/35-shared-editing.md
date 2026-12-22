# 35 — Online organization login and note editing

2026-10-13. Scope: create and edit shared logins and secure notes, including tags,
custom fields, and the user's folder/favorite. No organization offline queue.

## Trust and permissions

Use Bitwarden SDK organization crypto, initialized in a short-lived isolated client
with the confirmed membership's wrapped key. Never copy organization keys into the
main client. The encrypted cache retains the server's wrapped keys and ciphertext;
no plaintext persistence or new key format is introduced.

Require exactly one enabled, confirmed membership and one matching collection row
for every collection ID. Existing entries require explicit cipher `edit=true` and
`viewPassword=true`, at least one collection with `readOnly=false`, and at least one
with `hidePasswords=false`. Access can come from different collections, as in
Bitwarden's aggregate item permissions. Missing flags deny that capability.
Creation requires every selected collection to grant both capabilities. The UI
creates into one selected collection; it never transfers ownership or changes an
existing item's collections.

`manage` is collection administration, not a reason to ignore explicit read-only or
hide-password flags. Managers/admins with effective full access work when the server
reports false/false. Inconsistent or restrictive rows remain restricted. This is
conservative against privilege escalation. Reference: Vaultwarden collection
`to_json_details` at commit `64895524e481492130061b95aa4433118f6b1c59`:
https://github.com/dani-garcia/vaultwarden/blob/64895524e481492130061b95aa4433118f6b1c59/src/db/models/collection.rs

The reader also requires explicit item and collection disclosure permission before
exposing secrets, custom fields, notes, history, or AutoFill candidates. Hide-passwords
is client-side access control over data already encrypted to the organization; it
is not a cryptographic boundary against someone who possesses the organization key.
A fresh sync revokes browser access and refreshes suggestions before a save proceeds.
Permission loss clears/closes editors. Failure to persist refreshed access locks the
vault. These checks cannot detect a remote revocation while the device is offline;
previously authorized cached reads remain the existing offline-read behavior.

## Write protocol

1. Require full-vault scope, unlocked session, and no known offline state. Hold the
   existing cross-process recovery lease; reject outstanding uncertain writes or a
   changed disk cache.
2. Refresh the access token and fetch a complete sync. Check account and user keys;
   decrypt and persist refreshed permissions before any write.
3. Validate membership/collections and unchanged organization key. Existing writes
   compare revision, item key, ownership, collection set and the raw cached cipher
   against fresh sync. GET the individual cipher and compare it again. Any drift
   requires review. Collection ordering alone is ignored; membership is compared
   as a set. The draft stays available if permission remains.
4. Encrypt using the organization key through the SDK. Preserve the existing item
   key, collection IDs, opaque fields, attachments and passkey ciphertext. Password
   changes use the existing password-history rules. Reject partial/blob/legacy
   unkeyed ciphers, reprompt entries, and unsupported types.
5. Mark recovery before submitting. Existing entries use PUT with
   `lastKnownRevisionDate`; creation uses Bitwarden's `{cipher, collectionIds}`
   `/api/ciphers/create` endpoint. Validate response ownership and preserved payload.
6. Fetch a full sync again. Recheck permissions, keys and collections, verify stored
   payload and SDK decryption, then persist it and clear recovery. Success is only
   reported after this confirmation.

A lost reply, server rejection after submission, verification failure, lock, or cache
failure leaves recovery required. Vault does not retry or enqueue the shared write.
Unlock online and inspect the authoritative entry before retrying. A transport
failure before submission leaves the draft only in memory and shows the online-only
notice. Personal queued edits keep their existing behavior.

Revision checks use the server's existing concurrency contract. They cannot add a
server-side transaction or remove Vaultwarden timestamp precision/race limits.
Concurrent changes detected after submission produce uncertain recovery, not an
assertion that the write was rolled back.

## Tags and folders

Shared tag mutations use the same encrypted hidden `vault.tags.v1` field and checked
online write path. Changes are visible to organization readers. Batch previews keep
read-only/offline rows unchanged and report partial completion. No shared tags enter
pending storage. Folder/favorite are the current user's organization-item metadata;
folder IDs are verified online using personal folder crypto.

Folder deletion still rejects a folder containing shared entries. First move those
entries to No folder through the online properties editor, then preview deletion
again. This avoids routing shared items through a durable personal folder job or
trashing an organization entry. Other shared types, organization transfers,
collection administration, attachment/passkey writes and shared offline editing
remain outside this slice.

## Evidence and acceptance

`OrganizationTests` uses public SDK organization vectors, an isolated encrypted
cache/recovery store and a mock server. Cases cover permission combinations, hidden
contents, multiple collections, missing/duplicate membership and collections, key
rotation, offline create/edit/properties/tags, stale revisions and opaque metadata,
password history, shared creation, folder assignment, lost replies, post-write
revocation, lock and cache failure. No live account or real vault data was used.

Interoperability with a real Vaultwarden deployment and a second Bitwarden
client still needs confirmation, using disposable organization entries and different collection roles.
