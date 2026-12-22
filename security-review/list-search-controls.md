# List header and search controls

The shared Mac/iPad list header has separate Search, Tags and New controls. Tags
uses an outlined icon, filled when a filter is active; accessibility and help
retain the selected count.

The Mac list header owns a window-scoped local key monitor. Slash opens/focuses
search except while text fields/editors own focus or a sheet is attached.
Escape clears and closes search, including after focus moves away. The monitor
is removed when its view leaves the window. No vault storage or authorization
behavior changes.

The public Mac capture flow sends real AppKit key events and checks slash focus,
literal slash input, Escape, reopening, unfocused Escape and existing Trash
Command-F/Escape. Captures cover inactive/active tag icons and search states
in light and dark. This uses made-up entries only.

Build 109 makes the Mac focus handoff explicit after the header attaches to its
window. A one-shot AppKit bridge locates the visible editable field by its exact
header prompt, in the nearest containing subtree, then makes it first responder.
It runs on view attachment/layout, without a timed retry. The list is not focusable
while search is open. The capture check now clicks a row first and sends typed
characters through NSApp event dispatch instead of inserting directly into the
field editor. The previous fixture passed despite reported live focus failure;
physical keyboard acceptance remains separate.
