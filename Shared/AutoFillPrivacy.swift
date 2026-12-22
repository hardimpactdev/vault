/// Face ID completion is sufficient to reveal the authenticated foreground UI.
/// Host-active notifications may arrive seconds later in a credential extension.
struct AutoFillPrivacy {
    private(set) var covered = false
    private var backgrounded = false

    mutating func willResignActive() { covered = true }
    mutating func didEnterBackground() { backgrounded = true; covered = true }
    mutating func didBecomeActive() { backgrounded = false; covered = false }
    mutating func didUnlock() {
        guard !backgrounded else { return }
        covered = false
    }
}
