// Camera approval can arrive before the app becomes active again. Keep the
// presentation pending until both application activity and vault unlock allow it.
public struct CameraScanPresentation: Sendable {
    private(set) var pending = false

    public init() {}
    public mutating func permissionGranted() { pending = true }
    public mutating func cancel() { pending = false }
    public mutating func takeIfReady(active: Bool, unlocked: Bool) -> Bool {
        guard pending, active, unlocked else { return false }
        pending = false
        return true
    }
}
