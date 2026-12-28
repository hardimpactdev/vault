import Foundation
import Darwin

/// Only coordination metadata is persisted, never decrypted vault content.
public struct VaultWriteRecovery: Sendable {
    let directory: URL?
    var inspectMarker: @Sendable (URL) throws -> Bool = { url in
        var info = stat()
        if lstat(url.path, &info) == 0 { return true }
        let code = errno
        if code == ENOENT { return false }
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(code))
    }
    init(directory: URL? = nil) { self.directory = directory }

    private func location(_ name: String) throws -> URL {
        let root = try directory ?? VaultStorage.cacheURL().deletingLastPathComponent()
        return root.appendingPathComponent(name)
    }
    var required: Bool {
        // Storage failure must not turn an uncertain write into an offline unlock.
        (try? inspectMarker(location("write-needs-sync"))) ?? true
    }
    func mark() throws {
        var url = try location("write-needs-sync")
        try Data([1]).write(to: url, options: [.atomic, .completeFileProtection])
        var values = URLResourceValues(); values.isExcludedFromBackup = true
        try url.setResourceValues(values)
    }
    func clear() throws {
        let url = try location("write-needs-sync")
        do { try FileManager.default.removeItem(at: url) }
        catch where VaultCacheLoadError.missing(error) {}
    }
    /// Fail immediately instead of blocking the main actor while another process
    /// saves or reconciles. Hold through server response and encrypted cache save.
    func acquire() throws -> Lease {
        do { return try acquire("write.lock") }
        catch LockError.busy { throw VaultError.message("Vault is saving in another window. Try again when it finishes.") }
    }

    /// Separate from the write and credential locks. The OS releases flock on
    /// process exit. Never unlink the inode while another process could be waiting.
    func acquireRefresh(for binding: VaultBinding, timeout: Duration = .seconds(65)) async throws -> Lease {
        let name = "refresh-" + binding.fingerprint.map { String(format: "%02x", $0) }.joined() + ".lock"
        return try await waitForLease(name, timeout: timeout,
            message: "Vault is still refreshing in another window. Try again.")
    }

    private enum LockError: Error { case busy }

    private func waitForLease(_ name: String, timeout: Duration, message: String,
                              isolation: isolated (any Actor)? = #isolation) async throws -> Lease {
        let deadline = ContinuousClock.now + timeout
        repeat {
            try Task.checkCancellation()
            do { return try acquire(name) }
            catch LockError.busy {
                let remaining = deadline - ContinuousClock.now
                guard remaining > .zero else { break }
                try await Task.sleep(for: min(.milliseconds(50), remaining))
            }
        } while ContinuousClock.now < deadline
        try Task.checkCancellation()
        throw VaultError.message(message)
    }

    private static let credentialsBusy = "Vault is updating credentials in another window. Try again."

    /// Synchronous launch cleanup and cache migration cannot suspend. Leave the
    /// existing cleanup obligation or legacy cache intact if another owner is active.
    func withCredentialsIfAvailable<T>(_ body: () throws -> T) throws -> T {
        let lease: Lease
        do { lease = try acquire("credentials.lock") }
        catch LockError.busy { throw VaultError.message(Self.credentialsBusy) }
        defer { lease.release() }
        return try body()
    }

    /// Wait cooperatively, then serialize the entire compare-and-swap without
    /// suspension, network calls or user interaction while holding the lease.
    @MainActor
    func withCredentials<T>(timeout: Duration = .seconds(2), _ body: () throws -> T) async throws -> T {
        let lease = try await waitForLease("credentials.lock", timeout: timeout, message: Self.credentialsBusy)
        defer { lease.release() }
        try Task.checkCancellation()
        return try body()
    }

    private func acquire(_ name: String) throws -> Lease {
        let url = try location(name)
        let fd = open(url.path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, S_IRUSR | S_IWUSR)
        guard fd >= 0 else { throw VaultError.message("Could not coordinate the vault cache.") }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            let code = errno
            close(fd)
            if code == EWOULDBLOCK { throw LockError.busy }
            throw VaultError.message("Could not coordinate the vault cache.")
        }
        return Lease(fd)
    }
    final class Lease {
        private var fd: Int32
        fileprivate init(_ fd: Int32) { self.fd = fd }
        func release() { if fd >= 0 { flock(fd, LOCK_UN); close(fd); fd = -1 } }
        deinit { release() }
    }
}
