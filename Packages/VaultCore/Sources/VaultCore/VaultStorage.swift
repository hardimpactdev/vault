import Foundation
import CryptoKit
import Security
import LocalAuthentication
import os

/// Fixed messages only: Foundation errors may contain account paths or data.
enum VaultCacheLoadError: LocalizedError {
    case appGroupUnavailable, containerDenied, containerUnavailable, fileDenied, unreadable, decodeFailed, unsupportedVersion, migrationFailed
    static let missingMessage = "No saved vault cache was found on this device. Sign in to sync your vault."
    var errorDescription: String? {
        switch self {
        case .appGroupUnavailable: "Vault cannot access its App Group container. Check that the app and extensions have provisioning profiles that authorize group.com.nckrtl.vault."
        case .containerDenied: "Access to Vault's storage container was denied. Check the app's App Group provisioning and container permissions."
        case .containerUnavailable: "Vault's storage container could not be opened. Check app signing and storage availability."
        case .fileDenied: "Access to the saved vault cache or its App Group container was denied. Check app signing and file permissions."
        case .unreadable: "The saved vault cache could not be read from disk. The file has been kept."
        case .decodeFailed: "The saved vault cache could not be decoded. The file has been kept."
        case .unsupportedVersion: "The saved vault cache uses an unsupported version. Use a compatible Vault build."
        case .migrationFailed: "Vault could read its old cache, but could not copy it into the App Group container. Check app signing and container permissions."
        }
    }
    static func denied(_ error: Error) -> Bool {
        let value = error as NSError
        if value.domain == NSCocoaErrorDomain, [NSFileReadNoPermissionError, NSFileWriteNoPermissionError].contains(value.code) { return true }
        if value.domain == NSPOSIXErrorDomain, [Int(EACCES), Int(EPERM)].contains(value.code) { return true }
        return (value.userInfo[NSUnderlyingErrorKey] as? Error).map(denied) ?? false
    }
    static func missing(_ error: Error) -> Bool {
        let value = error as NSError
        return value.domain == NSCocoaErrorDomain && [NSFileNoSuchFileError, NSFileReadNoSuchFileError].contains(value.code)
            || value.domain == NSPOSIXErrorDomain && value.code == Int(ENOENT)
    }
}

public enum VaultStorage {
    private static let logger = Logger(subsystem: "com.nckrtl.vault", category: "storage")
    public static var group: String { Bundle.main.object(forInfoDictionaryKey: "VaultAppGroup") as? String ?? "group.com.nckrtl.vault" }
    public static func cacheURL() throws -> URL {
        #if os(macOS)
        let container: URL
        if Bundle.main.object(forInfoDictionaryKey: "VaultSharedStorage") as? Bool == true {
            guard let shared = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else {
                throw VaultCacheLoadError.appGroupUnavailable
            }
            container = shared
        } else { container = try legacyCacheURL().deletingLastPathComponent() }
        do { try FileManager.default.createDirectory(at: container, withIntermediateDirectories: true) }
        catch { throw VaultCacheLoadError.denied(error) ? VaultCacheLoadError.containerDenied : .containerUnavailable }
        #else
        guard let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else {
            throw VaultCacheLoadError.appGroupUnavailable
        }
        #endif
        return container.appendingPathComponent("vault-v1.json")
    }
    #if os(macOS)
    private static func legacyCacheURL() throws -> URL {
        try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
            appropriateFor: nil, create: true).appendingPathComponent("Vault/vault-v1.json")
    }
    #endif
    static func load(from location: URL? = nil) throws -> EncryptedVault? {
        let url = try location ?? cacheURL()
        #if os(macOS)
        if location == nil, Bundle.main.object(forInfoDictionaryKey: "VaultLegacyCacheMigration") as? Bool == true {
            return try loadDesktop(from: url, legacy: legacyCacheURL())
        }
        #endif
        return try read(url, scrubLookup: true)
    }

    #if os(macOS)
    // Independent of the shared cache and account epoch. An extension may
    // replace or delete both without access to the desktop's old container.
    private static func retirementMarker(for shared: URL) -> URL {
        shared.deletingLastPathComponent().appendingPathComponent("legacy-cache-needs-removal")
    }

    private static func markRetirement(for shared: URL) throws {
        var marker = retirementMarker(for: shared)
        try Data([1]).write(to: marker, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try marker.setResourceValues(values)
    }

    private static func unlinkIfPresent(_ file: URL) throws {
        // Never recursively remove a directory at a cache path. Only ENOENT
        // confirms absence when unlink itself did not succeed.
        guard unlink(file.path) != 0 else { return }
        let code = errno
        if code != ENOENT { throw NSError(domain: NSPOSIXErrorDomain, code: Int(code)) }
    }

    private static func retire(_ legacy: URL, shared: URL) throws {
        guard legacy != shared else { throw VaultCacheLoadError.migrationFailed }
        try unlinkIfPresent(legacy)
        try unlinkIfPresent(retirementMarker(for: shared))
    }

    private static func retireUnmarkedCopy(_ legacy: URL, shared: URL) throws {
        guard legacy != shared else { return }
        var info = stat()
        if lstat(legacy.path, &info) != 0, errno == ENOENT { return }
        // A denied lookup still needs a durable retry. Never unlink before
        // recording the obligation, even when the shared cache is gone.
        try markRetirement(for: shared)
        try retire(legacy, shared: shared)
    }

    static func loadDesktop(from shared: URL, legacy: @autoclosure () throws -> URL) throws -> EncryptedVault? {
        // Retry before reading shared storage, even if it is corrupt or gone.
        // The marker carries no data beyond its existence.
        let pending = (try? FileManager.default.attributesOfItem(atPath: retirementMarker(for: shared).path)) != nil
        let revocations = VaultRevocations(directory: shared.deletingLastPathComponent())
        if pending || (try? revocations.state()) != nil {
            // An extension can revoke the account and delete the shared file
            // before this desktop ever discovers the older unmarked copy.
            if pending { try? retire(legacy(), shared: shared) }
            else { try? retireUnmarkedCopy(legacy(), shared: shared) }
            return try read(shared, scrubLookup: true)
        }
        if let current = try read(shared, scrubLookup: true) {
            // Recover an interrupted migration or a copy left by an older app
            // that saved the shared cache without recording a cleanup marker.
            try? retireUnmarkedCopy(legacy(), shared: shared)
            return current
        }
        return try migrateLegacyCache(from: legacy(), to: shared)
    }

    static func deleteDesktop(shared: URL, legacy: @autoclosure () throws -> URL) throws {
        // Record the obligation before either deletion. Even a failed shared
        // unlink must not prevent retirement of the old copy.
        try markRetirement(for: shared)
        do {
            try unlinkIfPresent(shared)
        } catch {
            try? retire(legacy(), shared: shared)
            throw error
        }
        try retire(legacy(), shared: shared)
    }

    static func migrateLegacyCache(from legacy: URL, to shared: URL) throws -> EncryptedVault? {
        let directory = shared.deletingLastPathComponent()
        let recovery = VaultWriteRecovery(directory: directory)
        let lease = try recovery.acquire()
        defer { lease.release() }
        return try recovery.withCredentialsIfAvailable {
            let current = try loadSharedWithoutMigration(from: shared)
            let revocations = VaultRevocations(directory: directory)
            // Any account state (including pending cleanup) proves shared storage
            // was already in use. Older revocations may have only a marker file.
            if try current != nil || revocations.state() != nil {
                try? retireUnmarkedCopy(legacy, shared: shared)
                return current
            }
            guard legacy != shared,
                  try !FileManager.default.contentsOfDirectory(atPath: directory.path).contains(where: {
                      $0.hasPrefix("revoked-") || $0 == retirementMarker(for: shared).lastPathComponent
                  }),
                  let cached = try loadSharedWithoutMigration(from: legacy) else { return nil }
            do {
                try save(cached, to: shared)
                guard try loadSharedWithoutMigration(from: shared) == cached else { throw VaultCacheLoadError.migrationFailed }
                try markRetirement(for: shared)
                try revocations.save(.init())
            } catch { throw VaultCacheLoadError.migrationFailed }
            try? retire(legacy, shared: shared)
            return cached
        }
    }
    #endif

    struct SnapshotStamp: Equatable, Sendable {
        let inode: ino_t
        let size: off_t
        let seconds: Int
        let nanoseconds: Int

        init(_ url: URL) throws {
            var info = stat()
            guard lstat(url.path, &info) == 0 else { throw VaultCacheLoadError.unreadable }
            inode = info.st_ino
            size = info.st_size
            seconds = info.st_mtimespec.tv_sec
            nanoseconds = info.st_mtimespec.tv_nsec
        }
    }

    /// Ownership checks must observe the shared file without creating or rewriting it.
    static func loadSharedWithoutMigration(from location: URL? = nil) throws -> EncryptedVault? {
        try read(location ?? cacheURL(), scrubLookup: false)
    }

    private static func read(_ url: URL, scrubLookup: Bool) throws -> EncryptedVault? {
        let data: Data
        do { data = try Data(contentsOf: url) }
        catch {
            // fileExists also returns false for access failures. Only a genuine
            // missing-file error means a new installation without a saved vault.
            guard VaultCacheLoadError.missing(error) else {
                let failure = error as NSError
                let underlying = String(describing: failure.userInfo[NSUnderlyingErrorKey] ?? "none")
                logger.error("Cache read failed: domain=\(failure.domain, privacy: .public) code=\(failure.code, privacy: .public) underlying=\(underlying, privacy: .private) path=\(url.path, privacy: .private)")
                throw VaultCacheLoadError.denied(error) ? VaultCacheLoadError.fileDenied : .unreadable
            }
            return nil
        }
        let vault: EncryptedVault
        do { vault = try JSONDecoder().decode(EncryptedVault.self, from: data) }
        catch { throw VaultCacheLoadError.decodeFailed }
        guard vault.version == 1 else { throw VaultCacheLoadError.unsupportedVersion }
        guard scrubLookup else { return vault }
        // Scrubbing an obsolete plaintext lookup must not reject a readable
        // encrypted vault. If the rewrite fails, the field remains on disk and
        // the next load retries. Every ordinary save also omits that old field.
        let fields = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        if fields?["autoFillLookup"] != nil { try? save(vault, to: url) }
        return vault
    }
    static func save(_ vault: EncryptedVault, to location: URL? = nil) throws {
        var url = try location ?? cacheURL()
        try JSONEncoder().encode(vault).write(to: url, options: [.atomic, .completeFileProtection])
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try url.setResourceValues(values)
    }
    static func delete() throws {
        let url = try cacheURL()
        try VaultPendingStore(directory: url.deletingLastPathComponent()).clearIfEmpty()
        #if os(macOS)
        if Bundle.main.object(forInfoDictionaryKey: "VaultLegacyCacheMigration") as? Bool == true {
            return try deleteDesktop(shared: url, legacy: legacyCacheURL())
        }
        #endif
        do { try FileManager.default.removeItem(at: url) }
        catch where VaultCacheLoadError.missing(error) {}
    }
}

/// Authentication state lives in Keychain. An epoch belongs to one successful
/// login, independent of how often the encrypted sync body is rewritten.
public struct VaultBinding: Codable, Equatable, Sendable {
    let server: String
    let email: String
    let accountID: String
    let epoch: UUID?

    public init(_ cache: EncryptedVault) throws {
        struct Identity: Decodable {
            struct Profile: Decodable { let id: String }
            let profile: Profile
        }
        guard let id = try? JSONDecoder().decode(Identity.self, from: cache.sync).profile.id,
              !id.isEmpty, !cache.email.isEmpty else { throw VaultSyncIssue.signInRequired }
        server = try VaultAPI.canonicalServer(cache.server)
        email = cache.email.lowercased()
        accountID = id
        epoch = cache.epoch
    }

    /// Avoid persisting account details alongside cleanup metadata.
    var fingerprint: Data {
        let fields = [server, email, accountID, epoch?.uuidString ?? ""]
        return Data(SHA256.hash(data: Data(fields.map { "\($0.utf8.count):\($0)" }.joined().utf8)))
    }

    /// A fresh login changes the credential epoch even for the same account.
    func sameAccount(as other: VaultBinding) -> Bool {
        server == other.server && email == other.email && accountID == other.accountID
    }
}

struct VaultCredentials {
    var read: () throws -> String?
    var save: (String) throws -> Void
    var delete: (String) throws -> Void
    var deleteCache: () throws -> Void
    var coversLegacyGroup = true
    var inspectToken: (() throws -> String?)?

    static var live: Self {
        var store = Self(read: { try VaultKeychain.read("refreshToken") },
                         save: { try VaultKeychain.save($0, account: "refreshToken") },
                         delete: { try VaultKeychain.delete($0) }, deleteCache: { try VaultStorage.delete() },
                         inspectToken: { try VaultKeychain.read("refreshToken", migrateLegacy: false) })
        #if os(macOS)
        // The extension can erase the shared group. Only the app can also
        // certify deletion of the pre-migration Mac group.
        store.coversLegacyGroup = Bundle.main.object(forInfoDictionaryKey: "VaultLegacyKeychainGroup") != nil
        #endif
        return store
    }

    private struct BoundToken: Codable {
        let binding: VaultBinding
        let token: String
    }

    /// Compare without adopting or rewriting a legacy record during cleanup.
    func matches(_ fingerprint: Data, submitted: String? = nil, legacyOwner: VaultBinding? = nil) throws -> Bool {
        guard let raw = try (inspectToken ?? read)() else { return submitted == nil }
        guard let value = try? JSONDecoder().decode(BoundToken.self, from: Data(raw.utf8)) else {
            // A submitted token has already gone through legacy migration.
            return submitted == nil && legacyOwner?.epoch == nil && legacyOwner?.fingerprint == fingerprint
                && Self.isLegacyToken(raw)
        }
        return value.binding.fingerprint == fingerprint && (submitted == nil || value.token == submitted)
    }

    func store(_ token: String?, for cache: EncryptedVault) throws {
        guard let token, !token.isEmpty else { return try delete("refreshToken") }
        let value = try BoundToken(binding: VaultBinding(cache), token: token)
        try save(String(decoding: JSONEncoder().encode(value), as: UTF8.self))
    }

    private static func isLegacyToken(_ raw: String) -> Bool {
        !raw.isEmpty && raw.utf8.allSatisfy { (33...126).contains($0) && ![34, 91, 93, 123, 125].contains($0) }
    }

    /// The caller has verified the current cache against disk and unlocked its user key.
    func refreshToken(for cache: EncryptedVault) throws -> String? {
        guard let raw = try read() else { return nil }
        if let value = try? JSONDecoder().decode(BoundToken.self, from: Data(raw.utf8)) {
            guard !value.token.isEmpty, try value.binding == VaultBinding(cache) else { throw VaultSyncIssue.signInRequired }
            return value.token
        }
        // Only a pre-epoch cache may adopt a legacy opaque string. Never send
        // malformed JSON or adopt an old token after a failed account replacement.
        guard cache.epoch == nil, Self.isLegacyToken(raw)
        else { throw VaultSyncIssue.signInRequired }
        try store(raw, for: cache)
        return raw
    }
}

/// Keep pending ciphertext on disk when revoked. Only a fresh online login
/// may remove this account's marker. Its filename contains no account text.
struct VaultRevocations {
    let directory: URL?
    // A shared login boundary even for legacy caches with no credential epoch.
    // Keychain cleanup survives removal of the encrypted cache. The fingerprint
    // binds the obligation to one server, email, user ID and credential epoch.
    struct AccountState: Codable {
        var epoch = UUID()
        // A non-secret rotation counter remains readable when Keychain locks.
        var refreshRevision = UUID()
        var pendingKeychainCleanup: Data?
    }
    private func stateURL() throws -> URL {
        let root = try directory ?? VaultStorage.cacheURL().deletingLastPathComponent()
        return root.appendingPathComponent("account-session-v1.json")
    }
    func state() throws -> AccountState? {
        do { return try JSONDecoder().decode(AccountState.self, from: Data(contentsOf: stateURL())) }
        catch where VaultCacheLoadError.missing(error) { return nil }
    }
    func save(_ state: AccountState) throws {
        var url = try stateURL()
        try JSONEncoder().encode(state).write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try url.setResourceValues(values)
    }

    private func marker(_ cache: EncryptedVault) throws -> URL {
        let root = try directory ?? VaultStorage.cacheURL().deletingLastPathComponent()
        let account = try VaultAPI.canonicalServer(cache.server) + "\n" + cache.email.lowercased()
        let digest = SHA256.hash(data: Data(account.utf8)).map { String(format: "%02x", $0) }.joined()
        return root.appendingPathComponent("revoked-" + digest)
    }
    // Fail closed on storage errors, but only erase credentials for a confirmed marker.
    func isMarked(_ cache: EncryptedVault) throws -> Bool {
        do { _ = try Data(contentsOf: marker(cache)); return true }
        catch where VaultCacheLoadError.missing(error) { return false }
    }
    func blocked(_ cache: EncryptedVault) -> Bool {
        (try? isMarked(cache)) ?? true
    }
    func revoke(_ cache: EncryptedVault) throws {
        var url = try marker(cache)
        // Logout can arrive after the screen locks. This single non-secret byte
        // must still be writable then. Vault and pending files stay fully protected.
        try Data([1]).write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try url.setResourceValues(values)
    }
    func clear(_ cache: EncryptedVault) throws {
        do { try FileManager.default.removeItem(at: marker(cache)) }
        catch { if !VaultCacheLoadError.missing(error) { throw error } }
    }
}

public enum VaultKeychain {
    private static func query(_ account: String) throws -> [String: Any] {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "VaultKeychainGroup") as? String,
              !group.contains("$(") else { throw VaultError.message("Missing Keychain signing configuration.") }
        var attributes: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "com.nckrtl.vault",
                kSecAttrAccount as String: account, kSecAttrAccessGroup as String: group,
                kSecAttrSynchronizable as String: false]
        #if os(macOS)
        if Bundle.main.object(forInfoDictionaryKey: "VaultSharedStorage") as? Bool != true {
            attributes.removeValue(forKey: kSecAttrAccessGroup as String)
        }
        attributes[kSecUseDataProtectionKeychain as String] = true
        #endif
        return attributes
    }
    static func save(_ value: String, account: String, biometric: Bool = false) throws {
        var attributes = try query(account)
        attributes[kSecValueData as String] = Data(value.utf8)
        if biometric {
            let context = LAContext()
            var error: NSError?
            guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
                throw VaultError.message("Set up biometrics in system settings before enabling biometric unlock.")
            }
            var accessError: Unmanaged<CFError>?
            guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                              .biometryCurrentSet, &accessError) else {
                throw VaultError.message("Could not create biometric protection.")
            }
            attributes[kSecAttrAccessControl as String] = access
        } else {
            attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }
        // Replace atomically. A failed update must leave the old item available.
        var changes = attributes
        for key in (try query(account)).keys { changes.removeValue(forKey: key) }
        let status = SecItemUpdate(try query(account) as CFDictionary, changes as CFDictionary)
        if status == errSecItemNotFound {
            let added = SecItemAdd(attributes as CFDictionary, nil)
            guard added == errSecSuccess else { throw failure(added) }
        } else if status != errSecSuccess { throw failure(status) }
    }
    /// `reason` completes the system prompt "Vault is trying to …".
    public static func read(_ account: String, biometric: Bool = false, reason: String = "Unlock Vault",
                     context suppliedContext: LAContext? = nil, migrateLegacy: Bool = true,
                     evaluationChanged: @Sendable (Bool) -> Void = { _ in },
                     copyMatching: (CFDictionary, UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus = SecItemCopyMatching,
                     evaluate: (LAContext, LAPolicy, String) throws -> Void = evaluateBiometrics) throws -> String? {
        var attributes = try query(account)
        attributes[kSecReturnData as String] = true
        attributes[kSecMatchLimit as String] = kSecMatchLimitOne
        let context = suppliedContext ?? LAContext()
        if biometric {
            context.localizedReason = reason
            context.localizedFallbackTitle = ""
            attributes[kSecUseAuthenticationContext as String] = context
        }
        // A supplied context belongs to the visible request, including cancellation.
        let interactionNotAllowed = context.interactionNotAllowed
        defer {
            context.interactionNotAllowed = interactionNotAllowed
            if suppliedContext == nil { context.invalidate() }
        }
        if biometric, suppliedContext != nil {
            // Apple's embedded view is driven by evaluatePolicy after attachment.
            // An attributes-only ACL probe can itself require authentication.
            // Policy success is only a credential: the data query below must still
            // satisfy the stored .biometryCurrentSet ACL on this exact context.
            do {
                evaluationChanged(true)
                defer { evaluationChanged(false) }
                try evaluate(context, .deviceOwnerAuthenticationWithBiometrics, reason)
            }
            // Never allow Keychain to raise another prompt, or substitute a
            // login password/watch if the credential cannot satisfy the item.
            context.interactionNotAllowed = true
        }
        var result: CFTypeRef?
        var status = copyMatching(attributes as CFDictionary, &result)
        #if os(macOS)
        if status == errSecItemNotFound, let legacy = Bundle.main.object(forInfoDictionaryKey: "VaultLegacyKeychainGroup") as? String {
            attributes[kSecAttrAccessGroup as String] = legacy
            status = copyMatching(attributes as CFDictionary, &result)
            if migrateLegacy, status == errSecSuccess, let data = result as? Data, let value = String(data: data, encoding: .utf8) {
                // A biometric key is copied only after its existing access control
                // granted access; retain the same biometric protection in the group.
                try save(value, account: account, biometric: biometric)
                var old = try query(account)
                old[kSecAttrAccessGroup as String] = legacy
                let removed = SecItemDelete(old as CFDictionary)
                guard removed == errSecSuccess || removed == errSecItemNotFound else { throw failure(removed) }
            }
        }
        #endif
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data,
              let value = String(data: data, encoding: .utf8) else { throw failure(status) }
        return value
    }
    /// Called only by the off-main protected read. The callback owns its result
    /// until the semaphore resumes this worker; no actor/UI thread is blocked.
    public static func evaluateBiometrics(_ context: LAContext, policy: LAPolicy, reason: String) throws {
        let result = ItemEvaluation()
        context.evaluatePolicy(policy, localizedReason: reason) { allowed, error in
            result.allowed = allowed; result.error = error
            result.completed.signal()
        }
        result.completed.wait()
        if !result.allowed { throw result.error ?? VaultError.message("Authentication was not completed.") }
    }
    private final class ItemEvaluation: @unchecked Sendable {
        let completed = DispatchSemaphore(value: 0)
        var allowed = false
        var error: Error?
    }

    static func delete(_ account: String, remove: (CFDictionary) -> OSStatus = SecItemDelete) throws {
        let attributes = try query(account)
        func erase(_ record: [String: Any]) throws {
            let status = remove(record as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else { throw failure(status) }
        }
        #if os(macOS)
        // Keep the bound shared record available for ownership checks if
        // removal of the pre-migration copy fails.
        if let legacy = Bundle.main.object(forInfoDictionaryKey: "VaultLegacyKeychainGroup") as? String {
            var old = attributes
            old[kSecAttrAccessGroup as String] = legacy
            try erase(old)
        }
        #endif
        try erase(attributes)
    }
    private static func failure(_ status: OSStatus) -> VaultError {
        .message("Keychain access failed (\(status)). Unlock your device or use your master password.")
    }
}
