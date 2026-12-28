#if os(macOS)
import Foundation
import Security
import Darwin

// A filesystem socket transports bytes in kernel memory; it is not a vault file.
// Both endpoints are copies of this signed app, in the same private sandbox.
public enum VaultLocalSocket {
    public static func read<T: Decodable>(_ type: T.Type, from file: FileHandle, limit: Int = ChromeFraming.limit) throws -> T {
        var bytes = try ChromeFraming.read(from: file, maxSize: limit)
        return try ChromeFraming.decode(type, from: &bytes)
    }

    public static func write<T: Encodable>(_ value: T, to file: FileHandle, authorized: () -> Bool = { true }) throws {
        var bytes = try JSONEncoder().encode(value)
        defer { bytes.resetBytes(in: bytes.indices) }
        guard authorized() else { throw CancellationError() }
        try ChromeFraming.write(bytes, to: file)
    }

    public static func path() throws -> String {
        #if DEBUG
        // Explicit public-fixture bridge runs never share the real listener.
        // `VAULT_BRIDGE_DEMO_SOCKET=shared` opts a fixture run into the normal path
        // so a real Chrome relay can reach it; listen() never replaces a live listener.
        if ProcessInfo.processInfo.environment["VAULT_BRIDGE_DEMO"] == "1",
           ProcessInfo.processInfo.environment["VAULT_BRIDGE_DEMO_SOCKET"] != "shared" {
            return FileManager.default.temporaryDirectory.appendingPathComponent("vault-demo-bridge-socket").path
        }
        #endif
        let directory = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".vault-bridge")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                              attributes: [.posixPermissions: 0o700])
        var info = stat()
        guard lstat(directory.path, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR,
              info.st_uid == getuid(), info.st_mode & 0o077 == 0 else { throw Failure.untrusted }
        return directory.appendingPathComponent("s").path
    }
    public enum Failure: Error, Sendable { case unavailable, untrusted, invalidPath }
    static func address(_ path: String) throws -> sockaddr_un {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8) + [0]
        guard bytes.count <= MemoryLayout.size(ofValue: address.sun_path) else { throw Failure.invalidPath }
        withUnsafeMutableBytes(of: &address.sun_path) { target in target.copyBytes(from: bytes) }
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        return address
    }
    static func socketFD() throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Failure.unavailable }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout.size(ofValue: one)))
        var timeout = timeval(tv_sec: 1, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        return fd
    }
    public static func connect(at socketPath: String? = nil, expectedBundle: URL? = nil) throws -> Int32 {
        let fd = try socketFD()
        do {
            var address = try address(socketPath ?? path())
            let status = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard status == 0 else { throw Failure.unavailable }
            guard expectedBundle.map({ trustedBundledPeer(fd, bundle: $0) }) ?? trustedVaultPeer(fd) else { throw Failure.untrusted }
            return fd
        } catch { Darwin.close(fd); throw error }
    }
    public static func peerAudit(_ fd: Int32) -> audit_token_t? {
        var token = audit_token_t()
        var length = socklen_t(MemoryLayout.size(ofValue: token))
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) == 0,
              length == MemoryLayout.size(ofValue: token) else { return nil }
        return token
    }

    public static func trustedVaultPeer(_ fd: Int32) -> Bool {
        var uid: uid_t = 0; var gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0, uid == getuid() else { return false }
        guard let token = peerAudit(fd) else { return false }
        let audit = withUnsafeBytes(of: token) { Data($0) }
        var peer: SecCode?; var own: SecCode?; var requirement: SecRequirement?
        let rule = "anchor apple generic and identifier \"com.nckrtl.vault.mac\" and certificate leaf[subject.OU] = \"9SVJ4SYB9B\""
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: audit] as CFDictionary, [], &peer) == errSecSuccess,
              SecCodeCopySelf([], &own) == errSecSuccess,
              SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess,
              let peer, let own, let requirement,
              SecCodeCheckValidity(peer, [], requirement) == errSecSuccess else { return false }
        var peerStatic: SecStaticCode?; var ownStatic: SecStaticCode?
        guard SecCodeCopyStaticCode(peer, [], &peerStatic) == errSecSuccess,
              SecCodeCopyStaticCode(own, [], &ownStatic) == errSecSuccess,
              let peerStatic, let ownStatic else { return false }
        var peerInfo: CFDictionary?; var ownInfo: CFDictionary?
        guard SecCodeCopySigningInformation(peerStatic, [], &peerInfo) == errSecSuccess,
              SecCodeCopySigningInformation(ownStatic, [], &ownInfo) == errSecSuccess,
              let peerHash = (peerInfo as? [String: Any])?[kSecCodeInfoUnique as String] as? Data,
              let ownHash = (ownInfo as? [String: Any])?[kSecCodeInfoUnique as String] as? Data else { return false }
        return peerHash == ownHash
    }
    /// Safari uses a separate App Group socket. Trust only the exact signed
    /// containing app/embedded extension, with an audit token and code hash.
    public static func trustedBundledPeer(_ fd: Int32, bundle: URL, identifier: String? = nil) -> Bool {
        var uid: uid_t = 0; var gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0, uid == getuid(),
              let id = identifier ?? Bundle(url: bundle)?.bundleIdentifier,
              ["com.nckrtl.vault.mac", "com.nckrtl.vault.mac.safari", "com.nckrtl.vault.mac.autofill", "com.nckrtl.vault.chrome-bridge"].contains(id) else { return false }
        var token = audit_token_t(); var length = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) == 0,
              length == MemoryLayout<audit_token_t>.size else { return false }
        let audit = withUnsafeBytes(of: token) { Data($0) }
        var peer: SecCode?; var peerStatic: SecStaticCode?; var expected: SecStaticCode?; var requirement: SecRequirement?
        let rule = "anchor apple generic and identifier \"\(id)\" and certificate leaf[subject.OU] = \"9SVJ4SYB9B\""
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: audit] as CFDictionary, [], &peer) == errSecSuccess,
              SecStaticCodeCreateWithPath(bundle as CFURL, [], &expected) == errSecSuccess,
              SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess,
              let peer, let expected, let requirement,
              SecCodeCheckValidity(peer, [], requirement) == errSecSuccess,
              SecStaticCodeCheckValidity(expected, [], requirement) == errSecSuccess,
              SecCodeCopyStaticCode(peer, [], &peerStatic) == errSecSuccess, let peerStatic else { return false }
        var actualInfo: CFDictionary?; var expectedInfo: CFDictionary?
        guard SecCodeCopySigningInformation(peerStatic, [], &actualInfo) == errSecSuccess,
              SecCodeCopySigningInformation(expected, [], &expectedInfo) == errSecSuccess,
              let actual = (actualInfo as? [String: Any])?[kSecCodeInfoUnique as String] as? Data,
              let expectedHash = (expectedInfo as? [String: Any])?[kSecCodeInfoUnique as String] as? Data else { return false }
        return actual == expectedHash
    }
    public static func listen(at socketPath: String? = nil) throws -> Int32 {
        let path = try socketPath ?? path()
        var info = stat()
        if lstat(path, &info) == 0 {
            guard (info.st_mode & S_IFMT) == S_IFSOCK, info.st_uid == getuid() else { throw Failure.untrusted }
            // Never unlink a listening instance, even when its app version differs.
            let probe = try socketFD()
            var address = try address(path)
            let connected = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(probe, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
            }
            let code = errno
            Darwin.close(probe)
            guard connected != 0, code == ECONNREFUSED || code == ENOENT else { throw Failure.unavailable }
            guard unlink(path) == 0 || errno == ENOENT else { throw Failure.unavailable }
        }
        let fd = try socketFD()
        var address = try address(path)
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard bound == 0, chmod(path, 0o600) == 0, Darwin.listen(fd, 8) == 0 else {
            Darwin.close(fd); throw Failure.unavailable
        }
        return fd
    }
}


#endif
