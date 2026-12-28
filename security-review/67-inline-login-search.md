# 67 — Search across every exact-host login

Chrome's and Safari's native hosts cut the inline login list at 40 rows, so later
logins for the same host could not be reached. Both hosts now search all exact-host
logins first and cut the rows to the size of one reply afterwards
(`Shared/InlineLoginSearch.swift`).

## Contract

- `query` is optional and at most 256 UTF-8 bytes. Surrounding whitespace is ignored.
  A missing or blank query lists every exact-host login.
- A login matches when its username or its item name contains the query, ignoring case.
- `totalCount` is the number of matches before the rows are cut. It exceeds
  `suggestions.length` when some matches did not fit.
- No match gives `suggestions: []` and `totalCount: 0`. The list stays open.
- Encoded rows use at most 60 KiB of the 64 KiB frame. Row sizes are measured after
  JSON escaping.

**Chrome.** `query` is valid with `list-login` and `filter` only. A `filter` frame has the
`id` and `url` of the open `list-login` request on the same connection. It is refused as a
first frame and on code and card lists. The reply is another `suggestions` frame. Each
filter replaces the earlier offer, cancels its icon stream and restarts the 60-second
expiry. A refused frame ends the request.

**Safari.** `query` is valid with `action: "list"` and `mode: "login"` only. Each list returns
its own `token`, as before; cancel the earlier one.

## Security

- Only exact-host logins are searched. A related-domain login never appears, even when its
  name matches (finding 12 and note 58).
- Only the rows in the latest Chrome reply, or in the Safari reply that issued the token,
  can be selected. A match that did not fit was not offered and is refused.
- The query is used in memory for one comparison. It is not stored or logged.
- Chrome icons now come from the app's in-memory icon cache, with one lookup per host in
  each list, so typing does not repeat server requests.

Code and card lists keep their 40-row limit and have no `totalCount`.

## Tests

`MacTests/ChromeProtocolTests.swift` runs the controller over pipes, and
`Tests/SafariBrokerTests.swift` runs the broker: 60 logins with a match at number 55,
clearing and recovery, empty offers, refused frames and selections, related domains, and
2,000 logins with labels that grow when encoded. Not tested here: live Chrome and Safari.
