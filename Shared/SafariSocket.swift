#if os(macOS)
import Foundation
import Darwin

enum SafariSocket {
    static func path() throws -> String {
        guard let group = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: VaultStorage.group) else {
            throw VaultLocalSocket.Failure.unavailable
        }
        return group.appendingPathComponent("safari.sock").path
    }
    static func setTimeout(_ fd: Int32) {
        var timeout = timeval(tv_sec: 120, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
    }
}
#endif
