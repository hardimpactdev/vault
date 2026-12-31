# Direct release for built-in Conn

While Vault is unlocked, built-in Conn receives a requested website username,
password or one-time code, or a database connection, without **Share once**.

This replaces the per-request approval for Conn in
[62-mac-host-and-passkey-flow.md](62-mac-host-and-passkey-flow.md) and in the
resolution of [29-conn-can-replay-a-database-password.md](29-conn-can-replay-a-database-password.md).
Passkeys do not change: each ceremony still needs fresh verification.

## Who qualifies

`ConnectedApp.isBuiltInConn` requires all three: not paired, the ID
`dev.hardimpact.conn`, and the `trustedBrowser` tier. Being unpaired is not enough.
The property names the compiled grant and proves nothing about the caller. The
caller is proved by `authorized`, before and after the offer:

- the process audit token, signature and GUI policy of the live connection
- an enabled grant with the same `authorizationGeneration`
- the capability for this field: `loginRelease`, `otpRelease` or `databaseRelease`

Pairing cannot produce this grant. A paired record has an account binding, picker
capabilities only and another tier, and it cannot send `login-credential` or
`database-credential`. Paired apps keep the picker and **Share once**. Any other
unpaired app ID keeps the **Share once** window.

## What still runs

`offerRelease` is the only path for both XPC and the signed relay. For Conn it
skips `showWindow()` and nothing else:

1. `canReleaseCredentials()` checks the synced file, account and revocations.
2. `resolveRelease` matches the exact HTTPS site and port, or an eligible database
   entry. Hidden and reprompt entries never match.
3. The offer binds the app, grant generation, connection, request, capability,
   unlocked session, entry, destination and revision. `observeOffer` watches it.
4. `confirmRelease` resolves the offer again and requires an equal result.
5. `mayDeliver` and the XPC call check the grant, entry and session once more,
   after encoding and before the send.

A code with less than three seconds left waits for the next one. The offer stays
bound during the wait. A lock, revocation, account or entry change, disconnect,
second message or timeout cancels it at once. Another process can commit a sync
without a notice to this request. The wait then ends in step 4, which refuses it.

If the request needed Vault's unlock window, that window is hidden before the
release. A wait for the next code therefore never shows a **Share once** button.

## Locked Vault and idle timer

Without `allowUnlock: true` a locked Vault returns `locked` and shows nothing.
With it, the user unlocks first. That unlock and the request together authorize
the one release. An unlock through the relay counts as activity, as before.
A release never does, so repeated requests cannot keep Vault open.

## Accepted risk

- Code that controls the signed Conn app can read any login whose site it names,
  and any eligible database entry, while Vault is unlocked. It gets no prompt that
  the user could refuse. Before this change it could only list metadata and cause
  prompts. The exact-site check limits a mistake, not a compromised Conn, because
  Conn supplies the site.
- Conn can request the same entry again. Finding 29 reported this for databases.
  Its other half, the idle timer reset, stays fixed.
- The limits are the opt-in, which starts off, the lock policy, reprompt on
  sensitive entries, and **Recent access**, which records each release.

## Tests

Synthetic fixtures only. `ConnectedAppsXPCTests` sends real XPC calls from the
signed test host. `presentations` counts every window that Vault asks to show.

- `testBuiltInConnReleasesEachFieldAndDatabaseWithoutAWindowOrIdleReset`
- `testLockedVaultRefusesBuiltInConnOrUnlocksOnceAndReleases`
- `testBuiltInConnCodeWaitsForRolloverAndRechecksTheOffer`
- `testVaultChangeDuringRolloverCancelsBuiltInConnBeforeDelivery`
- `testAccessChangeDuringRolloverCancelsBuiltInConnBeforeDelivery`
- `testBuiltInConnStillNeedsAnExactSiteAndAnEligibleItem`
- `testBuiltInConnNeedsItsGrantSignatureAndCapabilityForEachRelease`
- `testOtherAppsStillNeedShareOnceForEveryRelease`
- `testPairedAppStillNeedsThePickerAndShareOnce`
- `ConnectedAppsTests.testOnlyTheUnpairedCompiledConnEntryIsBuiltInConn`
- `MacSessionBridgeTests.testConnRelayReleasesDirectlyAndOnlyAnUnlockCountsAsActivity`

The fixture for Conn uses Conn's ID with the test host's own signature. A signed
Conn app against a built Vault, and Touch ID on real hardware, still need
acceptance.
