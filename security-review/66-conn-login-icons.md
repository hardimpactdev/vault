# 66 — Website icons in Conn's login list

Build 139. Conn's inline login picker shows the same site icon
as the Chrome extension, instead of a generic key.

## Reply (Conn relay only)

A `list-login` reply (`status: "suggestions"`) may add one optional field to each suggestion:

```json
{ "id": "<item id>", "name": "…", "username": "…", "related": false, "recent": false,
  "icon": "<base64 PNG>" }
```

- `icon` is absent when Vault has no icon for that login. Conn must treat it as optional and
  keep its own fallback (the page favicon, then the key glyph). Older Conn builds ignore it.
- The PNG is at most 40 px on its longest side and at most 6,000 bytes (Chrome allows 12,000).
  Vault re-encodes the server's icon through ImageIO; it never forwards the server's bytes.
- All icons in one reply total at most 36,000 base64 characters, so the reply stays well
  inside the 64 KiB frame. Rows past the budget have no `icon`.
- A reply holds at most 40 rows, as before.

## Where the icon comes from

The same source as Chrome and the app: the Vaultwarden server's `/icons/<host>/icon.png`, using
`WebsiteIconDomain.host(for:)` for the host, through `WebsiteIconCache.shared`. That cache is
in memory only, holds 128 icons for 5 minutes (30 seconds for a miss), and is cleared on lock.
No icon or host is written to disk.

Chrome streams icons in separate messages after the rows. Conn's relay sends one reply, so
Vault waits for icons that the cache does not hold yet, for **at most 1.2 seconds**, then
replies with what is ready. A fetch still in flight keeps running and fills the cache, so the
next list has it. A missing or slow icon never blocks or fails the list.

## Security

- **Metadata, not a secret.** An icon is a public site image. No username, password, code or
  note goes into it. The row's `name` and `username` were already in the reply.
- **Exact site only.** Rows come from `VaultLoginRequest.matches`, which requires the
  exact HTTPS host and port Conn asked about. Icons are loaded only for those rows (finding 05
  and note 58 rules are unchanged). A page cannot ask for another site's icon.
- **The icon server stays inside Vault.** Conn gets bytes, never the Vaultwarden address.
  Conn makes no extra network call.
- **Host disclosure is unchanged.** The server learns a login's host when Vault asks for its
  icon, as in finding 07 for Chrome and the app. This adds that request for logins Conn lists
  after the user has unlocked Vault. The host is already the site Conn is on. Nothing else
  leaks. Finding 07's remedy (no server icons) still applies to every surface at once.
- **Unlock rules are unchanged.** The list needs an unlocked Vault. If Vault locks during
  the wait, the request already ends with `locked` and no reply is sent with icons.
- **Validation.** Non-image bytes, bytes over 256 KiB, a PNG over the byte cap, or an
  image ImageIO cannot decode give no icon for that row.

## Limits

- The first list for a site Vault has not shown recently can lack the icon if the server is
  slower than 1.2 seconds. The next list has it.
- A Vault server that does not serve icons gives no icon. Conn falls back as before.

## Tests

`MacTests/ConnLoginIconsTests.swift`: thumbnail size and PNG header, empty / non-image /
oversized / noisy input, icons only for rows with a host and an image, one fetch per host,
no server, the deadline leaving a slow icon out without holding the reply, the total budget.
`MacTests/MacSessionBridgeTests.swift`: the controller's `list-login` reply carries a valid
`icon` on a matching login and none when Vault has no icon.
