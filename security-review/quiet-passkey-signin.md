# Browser passkey sign-in

Chrome can offer a passkey while keyboard focus stays in the login field.
For a single match, Vault can preselect the identity and ask for Touch ID.
Automatic selection always requires fresh verification in that panel,
including when the site makes verification optional. An unlock in the
same panel counts. Otherwise the user must choose an identity in Vault.
Mac AutoFill always requires interaction.
See [62](62-mac-host-and-passkey-flow.md) for verification and tests.
