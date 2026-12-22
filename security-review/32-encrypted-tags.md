# Encrypted tag metadata — 2026-10-13

Decision and source references: [TAGS.md](../TAGS.md).

Use the existing SDK-encrypted hidden custom-field representation. Do not add a
plaintext tag index, query tags on the server, or put tag names into credential
provider/bridge responses. Tag filters require unlocked, viewable items; protected
entries do not leak membership through filtering. Selection is session-local.

Preserve malformed and duplicate markers rather than silently repairing them.
The ordinary editor cannot delete those markers as a side effect. Conflict
resolution keeps the complete selected marker object and its unknown metadata
under the checked item key, independently of other fields. Existing queue,
revision and uncertain-write protections remain in force. Selecting a complete
set avoids silently undoing another device's tag removal through an automatic union.

Compatibility is based on the standard upstream field schema and local SDK
round-trip tests. No live account data or other-client installation was used.
Other clients may reveal/edit hidden custom fields; hidden does not mean secret
from an unlocked authorized client. Real cross-client acceptance is still needed.
