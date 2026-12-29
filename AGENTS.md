# Vault development

Read README.md, DATABASE.md, CONNECTED_APPS.md and security-review/ before you
change behavior. DesignKit is a separate package checked out next to this repo
as `../design-kit`; read its `DESIGN.md` before you change UI.

## Working rules

- Start each change from updated `main` on a new branch and open a pull request.
- Use public fixtures and `VAULT_UI_DEMO=1`. Never read or change real vault data
  outside the app's normal flows. Never use a personal account for automated tests.
- Build from the command line, with output in a git-ignored `.build*` folder.
- Create your own simulators (`xcrun simctl create "vault-<task>" "iPhone 18 Pro"`),
  pass their UDIDs to every build, test and screenshot, and delete them when done.
- Write a new security note as `security-review/YYYY-MM-DD-<slug>.md`. Do not number it
  or add it to `security-review/README.md`; see "Adding a note" there.

## Verification

- `Scripts/fetch-bitwarden-sdk.sh` (or `Scripts/build-bitwarden-sdk.sh`), then
  `xcodegen generate`.
- `swift test --package-path Packages/VaultCore`: portable tests without an app or simulator.
- `Scripts/test-vm.sh`: those, signed Mac tests, iPhone/iPad simulator tests and
  extension tests. Set `VAULT_PHONE_SIMULATOR` and `VAULT_IPAD_SIMULATOR` to
  simulators you created.
- Capture every changed screen in light and dark on Mac, iPad and iPhone, and
  inspect the PNGs. See README.md for the demo commands. Follow DesignKit
  spacing, icons, notices and grouped rows. Logs alone do not prove a correct layout.
- `Scripts/build-release.sh mac|ios|chrome` reruns tests and packages a build
  with source revisions and a checksum.
- Never print signing passwords or private keys. Keep signing credentials out of
  the repository.

Report behavior, tests, capture paths, physical acceptance still needed, and
open decisions with each change. Keep device acceptance separate from mocked tests.
