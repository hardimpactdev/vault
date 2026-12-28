# 69 — Live filter, dynamic height and targeted replacement in the inline picker

Uses the `query`, `filter` and `totalCount` contracts of note 68. Changes one rule of
note 58 (V2, point 1) and one of the fill rules.

## Height

The picker asks for the height of all its rows. `inline.js` alone limits it, to the visible
viewport space above or below the field, and never covers the field: neither the input nor
a painted wrapper around it, whichever reaches further. If neither side has
room, the picker is too small for `intact()` and cannot be clicked. The picker keeps its
side while the rows fit there. Only the rows scroll; a line below them says how many there
are when they do not all fit, or when `totalCount` exceeds the rows. Heights still travel
through the extension worker only.

## Filter

- Text leaves the page's content script only from the username field the picker is
  anchored to, after a trusted `input` event, or as the field's text when the picker opens.
  The role is checked again before each send. Password, new-password, code and card fields
  never send text. A field that declares `autocomplete="one-time-code"` is a code field,
  whatever its name or label says. The content script never receives a label or a match count.
- Each key withdraws the rows at once (`invalidate-inline`): the worker clears the offer and
  the picker drops a pending click. The native request (`filter-inline`) waits 150 ms.
- One native request runs at a time. After its reply only the newest text is asked for.
  A reply or icon for older text is never shown or offered.
- An edit withdraws a pick at any point before the write, also one Vault already has. Chrome
  ends that native request; Safari discards its reply. The content script counts the edits,
  and the fill compares that count in the same step that writes, so an edit whose message has
  not reached the worker counts too. Nothing is written, remembered or submitted. A new list
  for the newest text follows, without an unlock, and settles in full.
- Both workers accept these messages only from the document that opened the picker. They
  cut the query to 256 bytes between characters.
- **Safari** takes the new offer before it cancels the earlier one. Cancelling the last offer
  ends an unlock that nothing has used, so the newest offer is held even when its text is
  superseded, until the next list replaces it. The receipt of a withdrawn pick is held in
  the same way. A failed list cancels what is held, and a
  list that returns after the picker closed is cancelled as an orphan.

## Settle time (note 58, V2)

A login list that replaces another login list because the user typed (`filterUpdate`) does
not restart the 500 ms wait, if the picker was already settled. It still drops a pending
click, and a click still needs 500 ms of reported visibility before it and one observer
period after it. A first list, unlock, error, lock, card or code list, or any other update
waits in full. A page cannot cause a refinement: it needs the user's own typing.

## Replacing typed text

A pick in a username picker carries the picker's token. `loginAnchor(token)` returns the
field only for the open picker's own token, and only that field, while it is still a
username field, may have its text replaced. Toolbar, shortcut and automatic fills carry no
token. Password, code and card fields that hold other text are still refused, and then
nothing is written.

## Limits

- A page can measure the picker's box (note 58). It knows the typed text, so it can infer how
  many exact-host logins match it. It learns no names, and the old 292 px cap no longer
  hides counts above five.
- Safari has no occlusion tracking, as before.

## Tests

Node tests in `Tests/Chrome` (`picker`, `inline-viewport`, `inline`, `background`, `fields`,
`login-submit`) and `Tests/Safari` (`background`, `packaging`). Not tested here: live Chrome
and Safari.
