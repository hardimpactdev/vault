# Native credential-provider panel sizing

The macOS AutoFill extension now reports the complete laid-out SwiftUI size
through preferredContentSize. The measured root uses its natural vertical size,
even when the system initially supplies a short container. Existing content
scrolling and screen-height bounds stay in MacProviderView.

The reusable hosting controller is shared by the production extension and public
provider fixtures. Fixtures consume preferredContentSize notifications instead of
calling fittingSize before taking screenshots. No credential, unlock, IPC or
passkey-write behavior changes.

The native regression starts in a 100-point container and checks initial expansion,
unlock growth, error growth and shrinkage. It fails with the old NSHostingController
preferredContentSize behavior and passes with the measured controller.
Eight provider states were captured and inspected in both appearances, including
Plumtree registration. This is fixture proof; the system-owned live website dialog
still needs user acceptance.
