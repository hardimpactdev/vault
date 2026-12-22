# Passkey registration destinations — second review

This round used public SDK fixtures only. No account, live vault item, website ceremony, or installed app was inspected.

## Destination findings

- Native Mac and iOS AutoFill, Safari, and the desktop Chrome bridge use `PasskeySaveView` and `PasskeyDestination.list`. The Mac native bridge sends that same destination metadata from the unlocked desktop session. The broker still accepts only an offered item ID and revision, and the save path checks fresh sync, server revision, and encrypted response before completion.
- Registration has an RP ID, not the original page URL. A personal login saved at `https://accounts.quillpad.example/login` is suggested for `quillpad.example`. A different password username does not hide a matching login; it only affects preference. Exact-path, regex, starts-with, never, HTTP, unrelated-site, and URL-less logins are not suggested by the HTTPS RP-domain rule, but active decryptable personal logins remain in **Choose another login** for explicit selection.
- Organization and trashed/archived entries are excluded. Reprompt, read-only, and unsupported personal entries are visible but disabled. An entry the SDK cannot decrypt is absent from `vault.items` and cannot be offered safely.
- A supported keyless personal login used to be visible but unable to save a passkey. Registration now uses the existing official SDK upgrade for the complete known legacy shape, then verifies decrypted name, notes, login values, URI rules, custom fields, password history, and the new item key before the server write. The preflight also compares the fresh server copy. Attachments, existing passkeys, unknown populated encrypted fields, and other unsupported legacy data still block the upgrade. The chooser states the limit without claiming that an ordinary Bitwarden edit will repair it.

The public Quillpad fixture follows a supported path. It does **not** identify which filter or state affected the reported item. That remains open until a disposable account reproduces the same item shape. No real-vault data was used to infer an item-key problem.

## Panel and action

The Mac provider panel measures its content and caps the scroll region to the available screen height. The footer stays outside that region. A 30-candidate fixture and a long-error fixture at a 390-point height show the last rows/error and Cancel in both appearances. Queued footer-action updates cancel their predecessor and read current selection/readiness after the layout yield.

## Verification

`Scripts/test-vm.sh` passed at `53202a9`: 265 Mac tests (3 existing skips), 246 iPhone tests, 246 iPad tests, and 115 Chrome/Safari fixtures. The focused Mac passkey suite passed 25 tests. Public Mac light/dark captures were retaken after the final fixture-label adjustment. These tests do not prove a live browser or native AutoFill ceremony, a physical device, or a specific real login.
