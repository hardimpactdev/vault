# Safari keyboard coordinate reproduction

This simulator-only WKWebView harness runs the actual `ChromeExtension/inline.js`
with a dummy password field and a mock extension transport. It reads no vault data
and uses no network login. The iframe is a local data URL with an inert Unlock Vault
button. It checks keyboard/layout behavior, not Safari extension messaging or Face ID.

Build with `./Scripts/SafariKeyboardProbe/build.sh`, then install the printed app
path in an iOS simulator. Launch with `simctl launch --console-pty` to capture the
metadata-only geometry log. Tap Password, wait through several 2.5-second visibility
polls, then tap Unlock Vault. The picker must remain present. Tapping outside must
still dismiss it.

Before 0.17.1, iOS 27 keyboard panning yielded fixed CSS `top:195px` but a client
rect at `top:-60px`, with `visualViewport.offsetTop == 255`. The mutation observer
removed the picker immediately, and its own removal triggered a reopen loop.
After the fix, a measured protected fixed-origin element converts between the
coordinate systems. The same test reports `verify-true` while typing and after
moving focus into the picker.

The browser regression tests in `Tests/Chrome/inline-viewport.test.mjs` model the
measured geometry and check that tampering/occlusion still fails closed.
