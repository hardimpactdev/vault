# Vault Studio

Vault's screen catalog and design workspace. It lives in the Vault repo and uses
the same SwiftUI views and shared DesignKit package as the shipping apps.

The catalog has 48 surfaces and 136 selectable states. It includes the account
screens, collections, entry details and editors, folder and tag panels, recovery
screens, SSH approval, browser requests, AutoFill and extension pages.
See [the inventory](INVENTORY.md) for the full list and native dialog call sites.

## Open on the Mac

Run in **build-vm**, in your own checkout:

```sh
python3 Scripts/studio.py --watch
```

Search for a screen, select a state, and switch between light and dark. The right
column explains when the surface appears and lists its actions, source files and
components. Choose a component in the toolbar to find its registered uses across
Vault. **Open window** shows the selected fixture in a separate native window.
Previews use the production view's full size, including its header and footer.
The canvas fits that size to the available space. Zooming in adds scrollable
space. Scroll long forms and lists, click controls, and edit the public demo data.
Saves apply to the current preview only. **Reset** restores the selected scenario.
Use **studio** as the demo master password. Cancel closes an embedded panel;
**Reopen preview** opens it again.

Save a Swift file to rebuild and relaunch. The selected surface, state and
appearance stay selected. A failed build leaves the last running preview open;
the log is `.build-studio/build.log`. Close Studio to stop the watcher.

Studio acquires `/tmp/vm-gui.lock` only while launching or capturing. It uses its
own build folder and only stops the process it started.

## iPhone and iPad

Build in build-vm:

```sh
python3 Scripts/studio.py --mobile --build-only
```

Install `VaultStudioMobile.app` into a task-owned simulator. Open and control it
through the Device panel. Choose a surface and state, then **Open preview**.
**Done** returns to the catalog. The views render on iOS; the Mac app does not
substitute a phone-shaped Mac composition for an iPhone or iPad screen.

The mobile target is for simulators and does not embed Vault's extensions.

## Capture and check

```sh
# Anywhere; no app build or account access.
python3 Scripts/studio.py --check-catalog

# build-vm only. Captures every Mac/extension state in light and dark.
python3 Scripts/studio.py --capture .build-studio/captures

# Check every preview at compact and large canvas sizes, too.
python3 Scripts/studio.py --capture .build-studio/layout-audit --audit-layout

# Narrow a design iteration.
python3 Scripts/studio.py --capture .build-studio/passkeys --surface chrome-passkey
```

The runner writes PNGs, `capture.log`, `coverage.json` and `layout-audit.json`.
The layout audit measures the rendered bounds at 420 × 430 and 820 × 720 points
in both appearances. It rejects cropped canvases and checks the editor heights
that reproduced the original header/footer clipping. A negative control retains
the old 640-point wrapper and confirms it is smaller than the real 680-point note.
The runner fails if a requested state is missing. WebKit captures wait for each
fixture's expected text, including asynchronous extension messages. A complete
capture matrix proves rendering, not authentication or browser interoperability.
Inspect the images before accepting a design change.

## Isolation and scope

The Studio apps have separate bundle identities and no Vault App Group or shared
Keychain entitlement. They start in demo mode before creating views. Each fixture
has a disposable session, injected public data and an API factory that rejects
network access. Studio never starts Vault's SSH agent or browser bridges.

The previews accept clicks, keyboard input and scrolling. Local Studio adapters
apply entry, folder, tag, trash and settings changes in memory. Authentication
accepts the public password **studio**. The SSH and startup switches simulate
their settings without starting an agent or registering a login item. A
fingerprint remains a fixture glyph, not a biometric evaluation. The state picker
sets the starting scenario; Reset restores it.

Extension previews run the real bundled HTML/CSS/JavaScript in nonpersistent
WebKit storage with an interactive Chrome API fixture. Inline suggestions render
in a real iframe below a sample login field, at their production content height.
Card suggestions open from the card number field of a sample checkout form; the
shipping detector picks the card fields, and choosing a demo card fills them.
Choosing a login fills the form; generating, submitting, saving, unlocking,
retrying and granting demo permissions update the preview. Remote navigation and HTTP requests
are blocked. WebKit requires the Mac network-client entitlement even to start
its helper processes for bundled files; Vault API access remains disabled.

The attachment fixtures show text and unavailable content. The scanner shows the
unavailable-camera fallback. Conflict review shows local/server differences and
an unavailable comparison. OS prompts and confirmation dialogs are recorded in
the inventory; they are not replayed against a real account. Browser focus,
transport, permissions, biometrics and physical-device acceptance remain separate
from Studio's layout fixtures.

## Add or change a surface

1. Edit the shipping view. Keep common controls in DesignKit.
2. Add its metadata and states to `Studio/Common/catalog.json`. Include triggers,
   actions, platforms, source paths and component uses. Component uses are
   registered by hand, including shared components that affect the composition.
3. Add the fixture in `StudioFixture` or its platform renderer. Inject data into
   the shipping view. Do not copy the layout into Studio.
   Catalog width/height values are proposals. Fixed-size sheets report their own
   size through the same layout used by the canvas, standalone windows and captures.
4. Run the catalog check, build, capture light/dark and inspect the result.

Studio-only presentation adapters use `VAULT_STUDIO`; they are absent from Vault's
shipping targets. The Studio targets define `DEBUG` in every configuration so
they always use the public fixture infrastructure.
