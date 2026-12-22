# Inline suggestions do not show that a login only shares the registrable domain

- **Severity:** medium
- **Category:** security
- **Location:** `Mac/ChromeNativeHost.swift:274`

## What is wrong

Default URI matching treats two hosts as the same site when `PublicSuffix.baseDomain` matches (`Shared/VaultModels.swift`). The inline list sends both exact and related items in one array. The `related` flag is set, and `picker.js` puts "Related website" only in the button's `aria-label`. The visible row is the item name and username.

The native window is better: it has a separate "Related websites" section. The inline picker does not.

Password save uses the same matcher. `PasswordSave.matches` can offer "Update" for an item whose saved host is only a sibling of the page. The button shows the item name, not the saved host.

Public-suffix sites such as `github.io` stay split, because the suffix list marks them. A subdomain the site owner does not control, such as `evil.example.com` against a login for `example.com`, does not.

## Impact

One click on a sibling host fills that login's password into the attacker's origin. A script-fired submit can also ask the user to overwrite that item's password. The user does not see that the match is not the exact host.

## Suggestion

Print "Related website" on the row, and show the saved host. Prefer exact host for inline fill and for save/update. Keep base-domain matches behind the native window's separate section.
