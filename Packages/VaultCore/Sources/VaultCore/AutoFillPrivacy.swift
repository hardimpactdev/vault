/// Face ID completion is sufficient to reveal the authenticated foreground UI.
/// Host-active notifications may arrive seconds later in a credential extension.
public struct AutoFillPrivacy: Sendable {
    public private(set) var covered = false
    private var backgrounded = false

    public init() {}

    public mutating func willResignActive() { covered = true }
    public mutating func didEnterBackground() { backgrounded = true; covered = true }
    public mutating func didBecomeActive() { backgrounded = false; covered = false }
    public mutating func didUnlock() {
        guard !backgrounded else { return }
        covered = false
    }
}
