// Camera approval can arrive before the app becomes active again. Keep the
// presentation pending until both application activity and vault unlock allow it.
struct CameraScanPresentation {
    private(set) var pending = false
    mutating func permissionGranted() { pending = true }
    mutating func cancel() { pending = false }
    mutating func takeIfReady(active: Bool, unlocked: Bool) -> Bool {
        guard pending, active, unlocked else { return false }
        pending = false
        return true
    }
}
