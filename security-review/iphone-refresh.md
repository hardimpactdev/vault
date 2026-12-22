# iPhone header and passkey compatibility

The iPhone uses a separate header. It now shares the tag icon control with Mac/iPad
and separates Tags, Sync and Lock into individual groups. No credential handling
or authorization changes.

A fixed encrypted public fixture
created through the macOS SDK web registration path verifies reading and signing
on both the macOS and original iOS SDK binaries. The fixture contains made-up data
under the existing public SDK test account. No live vault data is read or exported.

This proves encrypted passkey format compatibility, not a device's AutoFill setup, sync freshness, or physical website sign-in. Those remain live acceptance.

The AutoFill passkey panel now checks cached matches first. When none match, it
runs one normal guarded sync and reloads candidates. Matching cached credentials
stay available without a network request. Sync errors are shown as sanitized status,
and generation/cancellation checks prevent a locked session from resuming. Existing
sync guards handle account identity, write leases, cache persistence and recovery.
Regression coverage includes newly remote-created credentials, cached offline use,
and missing-credential offline status.
