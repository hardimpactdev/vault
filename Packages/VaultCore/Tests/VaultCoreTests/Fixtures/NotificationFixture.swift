import Foundation
@testable import VaultCore

@MainActor final class NotificationFixture: VaultNotificationConnection {
    var receive: (@MainActor (VaultNotification) async -> Void)?
    var starts = 0
    var closed = false
    var fail = false
    var connected = false
    func run(server: String, token: String, receive: @escaping @MainActor (VaultNotification) async -> Void) async throws {
        starts += 1; closed = false; self.receive = receive
        if connected { await receive(.refresh) }
        while !Task.isCancelled && !closed {
            if fail { throw URLError(.networkConnectionLost) }
            try await Task.sleep(for: .milliseconds(10))
        }
    }
    func close() { closed = true }
}
