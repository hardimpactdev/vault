# Session recovery and edit preservation — 2026-10-14

Verified an external review against main `9cefd00`. Public SDK fixtures and mocked HTTPS responses are used;
no real vault, account or physical device is used. Cryptography and durable
storage formats are unchanged.

| Finding | Verification and disposition |
| --- | --- |
| H-1 | Confirmed. Password, OTP, passkey, SSH and attachment failures could retain an unlocked session with a durable recovery marker. Each submitted write now locks before returning if reconciliation is still required, including cancellation and early returns. The marker stays until authenticated online unlock verifies and persists fresh encrypted state. The password sheet explains that unlock performs this check; its Check action cannot trigger the old sync/lock dead end. No uncertain write is replayed. |
| H-2 | Confirmed for Chrome fills/saves/lists and Conn Database requests. Failed or cancelled unlocks now keep the native password window and IPC request open. Busy unlock attempts do not cancel the request. Passive requests still return locked without prompting. Existing timeouts, explicit cancellation and lock notifications remain active. |
| H-3 | The reported tag/custom-field loss is already fixed on current main: Database payloads include non-schema fields, even when `draft.properties` is nil. The actual tag marker is `vault.tags.v1`; Database offline editing is excluded. A related defect remained: rebuilding those preserved fields dropped linked IDs and unknown field metadata. Database edits now retain the exact original encrypted JSON for every non-schema field, including tags, malformed markers, linked fields and metadata. Tests check ciphertext, tags, favorite, folder and clearing optional SSH fields. |
| M-1 | Confirmed. Conflict resolution now refreshes a missing token and refreshes/retries one rejected cipher read on HTTP 401. It preserves generation, token-rotation, server-snapshot and queue checks. Offline or repeated authorization failure retains the encrypted draft and explains how to resume. It does not submit a server write. |
| M-2 | Confirmed. OTP save now checks the pending queue and the session's edit/reveal permission before network access. It checks reveal permission again before submitting, and its payload rejects fresh server edit/view restrictions and archived entries. A queued draft stays unchanged. |
| M-3 | Reproduced, retained by design. The earlier security remediation deliberately treats a browser-owned unlock as provisional until a successful credential use. Dismissal, EOF or timeout must revoke an unused unlock, even when suggestions were shown. An already unlocked desktop session is not owned by the request and remains open. Promoting metadata-only inline suggestions would weaken that policy. The misleading EOF comment is corrected; regression coverage checks the ownership boundary. |
| M-4 | Confirmed. Registration treats nil and empty credential ID filters as unrestricted, matching assertion callbacks. Nonempty IDs, RP and user-handle filters and authorization still apply. |
| L-1 | Confirmed. Exact-only inline suggestions now state `related: false` directly. Related matches remain available in the native picker. |
| L-2 | Confirmed. SSH editing now uses the shared properties section for favorite, folder, tags and custom fields. The SDK payload, encrypted offline queue and server-response verification carry these properties. Legacy upgrade restrictions remain; a response that drops properties fails verification. |
| L-3 | Confirmed repeat requests. Both icon views share a bounded memory-only cache keyed by server and host. Concurrent rows share one fetch, scrolling reuses cached bytes, and missing icons have a short negative cache. Capacity is 128 entries, each transport-limited to 256 KB. Icons expire after five minutes, misses after 30 seconds. Lock clears/cancels cached and in-flight requests; late results cannot repopulate it. The bounded transport still uses a separate ephemeral URLSession for each actual miss. No disk cache or domain index is added. |

## Regression coverage

- `OfflineEditingTests`: immediate lock and online recovery without replay for
  password, OTP, SSH and attachment removal; offline recovery stays locked;
  pending/session/fresh-server OTP guards; conflict refresh after offline relaunch,
  one 401 retry and repeated failure; SSH property queue/publication and tampering.
- `PasskeyUpdateTests`: uncertain, tampered, interrupted and cache-failed registration
  is locked immediately; empty/nil/matching/wrong IDs, RP, user handle and authorization.
- `DatabaseEditorTests`: exact non-schema ciphertext/metadata preservation,
  linked IDs, tags, favorite/folder and schema edits.
- `MacSessionBridgeTests`: simulated biometric cancellation and password typo keep
  Chrome and Conn windows open, accept retry and preserve provisional-unlock policy.
  Callbacks are injected so tests cannot use the real desktop coordinator.
- `WebsiteIconCacheTests`: concurrent fetch sharing, server/host separation, eviction,
  negative caching, clearing and interrupted completion.

## Acceptance boundary

VM suites and public UI captures passed. Mocked biometric
callbacks do not prove real Touch ID behavior. Live Safari password saving,
Chrome/Conn unlock fallback, physical AutoFill and cross-device preservation still
need user acceptance. Shared offline editing and embedded iframes remain deferred.
