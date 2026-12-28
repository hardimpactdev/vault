#if os(macOS)
import Foundation

/// A request can start on the accept thread and finish on the main actor.
/// Closing the connection and leaving the operation may both end it.
public final class MacActivityAssertion: @unchecked Sendable {
    public typealias Begin = @Sendable (String) -> MacActivityAssertion

    private let lock = NSLock()
    private var onEnd: (() -> Void)?

    public init(reason: String) {
        let process = ProcessInfo.processInfo
        let token = process.beginActivity(options: [.userInitiatedAllowingIdleSystemSleep, .latencyCritical],
                                          reason: reason)
        onEnd = { process.endActivity(token) }
    }

    init(onEnd: @escaping @Sendable () -> Void) { self.onEnd = onEnd }

    public func end() {
        let action = lock.withLock {
            defer { onEnd = nil }
            return onEnd
        }
        action?()
    }

    deinit { end() }
}
#endif
