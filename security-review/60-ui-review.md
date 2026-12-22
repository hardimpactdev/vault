# 60 — UI review fixes (V14–V17, V19, Low UI items)

Source: the 2026-11-10 review.
No security boundary changes. No vault data, Keychain item or real account was used.

## What changed

- **V14. New login sheet.** `NewItemButton` no longer wraps `LoginEditor` in a
  580 × 680 frame; the editor keeps its own 560 × 720. The other editors from +
  (record, SSH key, database, TablePlus) never had a wrapper.
- **V15. Database on iPhone.** `EntryCreationButton` has a Database branch: "New
  database" in the Databases section and "Database" in the "New entry" menu. Both
  present `DatabaseEditor`, as the Mac/iPad + does.
- **V16. Typed tags.** The editor that hosts the properties section (login, record,
  SSH key, standalone properties) owns the "New tag" text. Save adds a non-empty
  typed tag first (`EntryProperties.commitTypedTag`); an invalid tag stops Save and
  shows the reason. Return in "New tag" adds the tag: while that field has text, the
  Mac sheet drops Return from Save (`VaultSheet.holdsReturn`). The database editor
  does the same for its connection-URL field, whose Return already means Fill.
  Database entries have no properties section.
- **V17. Visible vault filter.** On the Mac the filter stays in the "All items"
  context menu. The list, Trash and Password health headers show the active filter
  under the title (`ScopedTitle`, matching the iPhone header); clicking it shows all
  vaults again. The filter menu checks the current choice on every platform
  (`Toggle` items). Empty list, Trash and Health states name the filter. The iPad keeps its sidebar filter menu.
- **V19. iOS AutoFill on DesignKit.** Password, passkey, passkey-creation and
  password-save screens use `AutoFillScreen` (`kitContent`, `KitGroup`, `KitNotice`,
  Kit buttons and fields; `Shared/AutoFillParts.swift`). The extension applies
  `.kitAppearance()` once at its hosting root (`CredentialProviderViewController.show`).
  Unlock offers `Biometry.label` with its symbol first, then the master password;
  Return submits it. "Passkeys" and "Passwords" groups show only with rows. The
  configuration and "Passkey unavailable" screens use the same parts. Fill, unlock,
  privacy cover and save logic is unchanged.
- **Escape.** `SheetAction(cancels:)` on a lone Done now keeps Return and adds
  Escape. Escape closes folder deletion, tag edit, tag assignment, tag preview, tag
  management, tag filter, folders, pending changes and the attachment preview.
  Cancel already discarded edits without a confirmation in these sheets, so Escape
  matches Cancel; no confirmation was bypassed.
- **Two-step login.** Mac sign-in and "Sign in to sync" show the authenticator
  field only when the server offers provider 0. Otherwise they show a notice that
  the account's method is not supported (`Shared/VaultTwoFactor.swift`).
- **DesignKit.** ⌘F hints use one `KitKeyCap`. The list uses `KitScrollView`. SSH key
  source and iPhone health filter use `KitSegmented`. Password history uses
  `KitDisclosure`. Pending-change status uses `KitIcon.pending` and `.alert`. The
  Mac/iPad list header is one `KitToolbarGroup` (search, tags, +); the iPhone header
  is unchanged.
- **Dead code.** Pending changes never routes a Database draft to an editor and
  hides "Edit draft" for it (`PendingChangesView.canEditDraft`).
- **Extension pages.** Safari `setup.html` (source, then
  `Scripts/build-safari-resources.py`) and Chrome `inline-setup.html` use the
  neutral browser tokens: panel, text and secondary greys, an ink primary button,
  weight 600, and a visible focus ring.
- **Studio.** New-entry states (login, record, SSH, database) open through
  `NewItemButton.editor`, the builder + uses, so a wrapper there shows in captures.
  The Mac demo's `login-new` and `database-new` sheets use it too. Catalog: `detail`
  lists `KitFieldRow` and `KitDisclosure`; `attachment` lists its real system views;
  new `safari-setup` entry (a checked copy in `Studio/Web/safari`, kept in sync by
  `Scripts/studio.py --sync-fixtures` and verified by `--check-catalog`). VaultStudio
  on macOS sets `ASSETCATALOG_COMPILER_APPICON_NAME: ""`.
- **Capture hooks (Debug only).** `VAULT_UI_SCOPE` and `VAULT_UI_SECTION` open the
  demo with a filter and section. `VAULT_UI_HISTORY_OPEN=1` opens password history.
  VaultStudioMobile opens one preview from `VAULT_STUDIO_SURFACE`/`VAULT_STUDIO_STATE`,
  in a full-screen cover after launch, as its catalog does. Hosting the preview's
  navigation stack directly as the window root made UIKit assert ("nest wrapped
  navigation controllers") for every surface, including unchanged ones. The
  extension still hosts its screen in a child `UIHostingController`, as before; its
  real presentation needs the physical AutoFill check.

## Not changed

- `Vault/VaultItemIcon.swift` is unused, but three Mac targets list it by path in
  `project.yml`. Removing it needs those lines removed too; this slice left `project.yml` alone.
- Tag icons stay SF Symbols (`tag`, `tag.fill`): DesignKit has no tag case. The
  offline sync status keeps `wifi.slash` for the same reason.
- Pending changes keeps its hand-made disclosure rows: their content is group rows
  with hairlines, which `KitDisclosure` would inset and merge.

## Tests and captures

`Scripts/test-vm.sh` passed in the build VM on its own simulators at `da9c539`: Mac 397 tests
(3 skipped, 0 failures), iPhone 274, iPad 274 (0 failures each), extensions 146/146,
Rust agent 6, forwarded OpenSSH and App Group checks OK. New unit test:
`testTypedTagCommitsOnSaveAndKeepsInvalidText`. Captures, light and dark each:

- `mac/` (64): list, filter by folder (list, empty Identities, Health, Trash), entries,
  tags, Settings, Health, Trash, and every sheet. `login-new` is 560 × 720 pt, unclipped.
- `iphone/`, `ipad/`, `ipad2/` (22 + 22 + 6): list, Health (`KitSegmented`), Trash, login
  detail, new login, new database, properties, new SSH key (`KitSegmented`), folders,
  pending, tag filter. The iPad list header is one glass group.
- `iphone-scope*/`, `ipad-scope*/`: the folder filter on list, Health, Trash and an
  empty section. iPhone names it in the header and empty notice; iPad keeps it in
  the sidebar menu.
- `iphone-history/`: password history open (`KitDisclosure`).
- `autofill/` (40) and `autofill-inset/` (16): Studio mobile previews of every
  AutoFill state on iPhone and iPad.
- `studio/`: Safari popup, Chrome popup, login editor (new through `NewItemButton`),
  sync sign-in (authenticator field), sign-in, entry details.

## Limits

- The Mac list captures render glass toolbar groups without their glass (the
  capture path draws the view, not the window); this matches the baseline captures.
- The unsupported two-step notice has no fixture; it is checked by reading only.
- Escape and Return behaviour on Mac sheets is not covered by a key test.
- `PasskeySaveView` (Shared, also used on the Mac) keeps its own row and button
  styles inside the new "Create passkey" group.
- AutoFill was checked in Studio mobile, not in a real AutoFill presentation.
