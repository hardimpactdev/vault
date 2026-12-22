# Chrome request panel sizing

The native browser request panel now follows the complete SwiftUI content height
when loading, unlock, passkey choices, and errors change. A plain AppKit container
prevents the hosting view from independently adding transparent title-bar height.
The top edge stays fixed; existing long-list scrolling stays in place.

No authentication, origin validation, credential selection, storage or IPC behavior
changes. The new sizing callback checks controller lifetime before changing a window.

Validation: a native window regression covers loading to empty, error growth and
error removal. It fails on the previous sizing behavior. Public demo captures cover
empty, loading-to-empty, error, loading, unlock, choices and creation in light/dark.
Real website and physical credential-provider acceptance remain separate.
