import Foundation
import Observation
import CryptoKit
import LocalAuthentication
import BitwardenSdk

@MainActor @Observable
public final class VaultSession {
    public static var isTestHost: Bool {
        #if DEBUG
        ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil || NSClassFromString("XCTestCase") != nil
        #else
        false
        #endif
    }

    #if VAULT_STUDIO
    @ObservationIgnored public var studioAction: (String) -> Void = { _ in }
    /// The made-up account and SSH key come from the Studio app, which owns the demo data.
    @ObservationIgnored public var studioAccount: () -> EncryptedVault? = { nil }
    @ObservationIgnored public var studioSSHKey: () -> SshKeyView? = { nil }
    @ObservationIgnored private var studioConflict: VaultConflict?
    private func studioPassword(_ value: String) -> Bool {
        guard value == "studio" else { error = "Use studio as the demo password."; return false }
        error = nil; return true
    }

    private func studioStore(_ original: VaultItem, properties: EntryProperties?) {
        var item = original
        if let previous = items.first(where: { $0.id == original.id }) {
            item.fields = previous.fields; item.favorite = previous.favorite; item.folderID = previous.folderID
        }
        if let properties {
            item.fields = properties.fields.map(\.sdkValue)
            item.favorite = properties.favorite; item.folderID = properties.folderID
        }
        if let index = items.firstIndex(where: { $0.id == item.id }) { items[index] = item }
        else { items.append(item) }
        error = nil; studioAction("Saved \(item.name) in this demo")
    }

    /// Layout metadata only. Compiled solely into the separate Studio applications.
    public func prepareStudio(pending: [PendingVaultItem] = [], trash: [VaultItem] = [], issue: VaultSyncIssue? = nil, conflict: VaultConflict? = nil) {
        pendingItems = pending
        self.trash = trash
        syncIssue = issue
        studioConflict = conflict
    }
    #endif
    /// Internal write/sync fences cover the entire snapshot. External offers
    /// bind to the authorization generation and the selected item token.
    public private(set) var authorizationGeneration = UUID()
    public private(set) var itemRevisions: [String: UUID] = [:]
    @ObservationIgnored private var reviewDigests: [String: Data] = [:]
    @ObservationIgnored private var adopting = false

    public func stillReviewed(_ id: String, in revisions: [String: UUID]) -> Bool {
        guard let token = revisions[id] else { return false }
        return itemRevisions[id] == token
    }

    func invalidateAuthorization() {
        authorizationGeneration = UUID()
        accessRevision = UUID()
    }

    public private(set) var accessRevision = UUID()
    #if os(macOS)
    /// Also covers provider and server revocation, which lock the session directly.
    @ObservationIgnored public var didLock: (() -> Void)?
    @ObservationIgnored public var accountChanged: ((VaultBinding?) -> Void)?
    #endif
    public var items: [VaultItem] = [] {
        didSet {
            invalidatePasswordHealth()
            accessRevision = UUID()
            if !adopting {
                // In-memory edits have no corresponding verified wire document.
                let old = Dictionary(grouping: oldValue, by: \.id)
                var next: [String: UUID] = [:]
                for item in items {
                    if let matches = old[item.id], matches.count == 1, let previous = matches.first,
                       item.presentationID == previous.presentationID, item.canViewSecrets == previous.canViewSecrets,
                       item.viewPassword == previous.viewPassword, item.repromptPolicy == previous.repromptPolicy,
                       item.deletedAt == previous.deletedAt, item.collectionIDs == previous.collectionIDs,
                       item.organizationID == previous.organizationID, item.card == previous.card,
                       item.fields == previous.fields, item.isLogin == previous.isLogin,
                       item.database == previous.database, item.rawURIMatches == previous.rawURIMatches,
                       item.sshPublicKey == previous.sshPublicKey, item.sshFingerprint == previous.sshFingerprint,
                       item.serverAllowsEdit == previous.serverAllowsEdit, item.sharedEditable == previous.sharedEditable,
                       ExactUTF8.equal(item.totp, previous.totp), item.cipherRevision == previous.cipherRevision {
                        next[item.id] = itemRevisions[item.id]
                    } else { next[item.id] = UUID() }
                }
                reviewDigests = [:]
                itemRevisions = next
            }
        }
    }
    public private(set) var trash: [VaultItem] = []
    public var organizations: [VaultOrganization] = []
    public var collections: [VaultCollection] = []
    public var folders: [VaultFolder] = []
    public var unavailableOrganizationCount = 0
    public var passkeys: [VaultPasskey] = []
    public private(set) var registrationNeedsReview = false
    public private(set) var passwordSaveNeedsReview = false
    public private(set) var sshSaveNeedsReview = false
    public private(set) var attachmentNeedsReview = false
    public private(set) var duplicateStatus: String?
    @ObservationIgnored private var duplicateAPI: VaultAPI?
    public private(set) var attachmentItemID: String?
    public private(set) var attachmentStatus: String?
    public private(set) var attachmentProgress: Double?
    @ObservationIgnored private var attachmentAPI: VaultAPI?
    @ObservationIgnored private var attachmentPreparation: Task<AttachmentEncryptResult, Error>?
    @ObservationIgnored private var attachmentOperation: UUID?
    public private(set) var pendingItems: [PendingVaultItem] = []
    public private(set) var pendingFolders: [PendingFolderSummary] = []
    public private(set) var pendingIssue: String?
    public private(set) var isolatedPending: [IsolatedPendingChange] = []
    public private(set) var pendingOverBudget = false
    public var pendingOperationCount: Int { pendingItems.count + pendingFolders.count }
    public var hasPendingChanges: Bool { pendingOperationCount > 0 || !isolatedPending.isEmpty || pendingIssue != nil }
    var hasPublishablePendingChanges: Bool {
        return pendingItems.contains { $0.state == .queued && !pendingEditors.values.contains($0.id) }
            || pendingFolders.contains { $0.job.effectiveState == .queued }
    }
    /// App presentation uses local drafts immediately. `items` remains the
    /// confirmed server snapshot used by AutoFill and server-side operations.
    public var displayItems: [VaultItem] {
        guard isUnlocked, case .fullVault = readScope else { return items }
        var result = items
        let positions = Dictionary(items.enumerated().map { ($0.element.id, $0.offset) }, uniquingKeysWith: { first, _ in first })
        for pending in pendingItems {
            if let index = positions[pending.item.id] {
                if hasItemAccess(result[index]) { result[index] = pending.item }
            } else if pending.existingID == nil { result.append(pending.item) }
        }
        return result.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    public func pendingChange(for itemID: String) -> PendingVaultItem? {
        pendingItems.first { $0.item.id == itemID }
    }

    // Multiple sheets can overlap during dismissal. Only the owner of a token
    // releases it. Registration never grants access to the underlying draft.
    @ObservationIgnored private var pendingEditors: [UUID: UUID] = [:]

    public func beginPendingEdit(_ pending: PendingVaultItem?, token: UUID) {
        guard isUnlocked, let pending, pending.state == .queued, pendingIsCurrent(pending) else { return }
        pendingEditors[token] = pending.id
    }

    public func endPendingEdit(_ token: UUID) {
        pendingEditors.removeValue(forKey: token)
    }

    public func canReviewPending(_ pending: PendingVaultItem) -> Bool {
        canReleaseMainAppSecrets() && pendingIsCurrent(pending)
    }

    /// SwiftUI can ask about every row on each layout pass. This is a
    /// presentation hint only. Reopen the durable record for user actions.
    public func canDisplayPending(_ pending: PendingVaultItem) -> Bool {
        guard isUnlocked, case .fullVault = readScope,
              let current = pendingItems.first(where: { $0.id == pending.id }),
              current.snapshot == pending.snapshot, current.payloadDigest == pending.payloadDigest,
              current.item.id == pending.item.id,
              pending.existingID == nil || pending.existingID == pending.item.id,
              current.item.canViewSecrets, !current.item.requiresMasterPassword,
              pending.item.canViewSecrets, !pending.item.requiresMasterPassword else { return false }
        if let current = items.first(where: { $0.id == pending.item.id }) {
            return hasItemAccess(current)
        }
        if let deleted = trash.first(where: { $0.id == pending.item.id }), deleted.requiresMasterPassword { return false }
        return true
    }

    private func pendingIsCurrent(_ pending: PendingVaultItem) -> Bool {
        guard canDisplayPending(pending) else { return false }
        #if !VAULT_STUDIO
        guard let cache, let queue = try? pendingStore.load(),
              (try? queue.validateAccount(vault: cache)) != nil,
              queue.account.encryptedKey == cache.encryptedKey,
              let change = queue.changes.first(where: { $0.id == pending.id }),
              change.snapshot(in: generation) == pending.snapshot,
              pending.payloadDigest == SHA256.hash(data: change.payload),
              (try? VaultPendingChanges.validatePayload(change.payload).id) == pending.item.id else { return false }
        #endif
        return true
    }

    public enum EditorAccess: Sendable { case allowed, covered, denied }

    /// Retention is separate from permission to reveal or save. An ordinary
    /// revision change leaves an authorized draft available for reconciliation.
    public func editorAccess(itemID: String?, pending: PendingVaultItem? = nil,
                      requires permission: KeyPath<VaultItem, Bool>) -> EditorAccess {
        guard isUnlocked else { return .denied }
        if let pending {
            guard itemID == pending.item.id, pending.state == .queued, pendingIsCurrent(pending),
                  pending.item[keyPath: permission] else { return .denied }
        }
        if let itemID, pending == nil || pending?.existingID != nil {
            guard let current = items.first(where: { $0.id == itemID }),
                  current[keyPath: permission], hasItemAccess(current) else { return .denied }
        }
        if ownsWriteMarker {
            return snapshotIsCurrent() ? .covered : .denied
        }
        return canReleaseMainAppSecrets() ? .allowed : .denied
    }

    public enum DetailAccess: Sendable { case fields, transfer, covered, reprompt, unavailable }

    public func detailAccess(_ item: VaultItem) -> DetailAccess {
        if ownsWriteMarker && isUnlocked {
            return attachmentItemID == item.id ? .transfer : .covered
        }
        if canReveal(item) { return .fields }
        return isUnlocked && item.requiresMasterPassword ? .reprompt : .unavailable
    }

    public func canEditDisplayedItem(_ item: VaultItem) -> Bool {
        canReveal(item) && (pendingChange(for: item.id).map { $0.state == .queued && !pendingOverBudget } ?? true)
    }

    // Only the decrypted state installed by adopt can be reused by sync.
    @ObservationIgnored private var adoptedRevision: UUID?
    @ObservationIgnored private var storageRevision = UUID()
    private var storedCache: EncryptedVault? {
        didSet { storageRevision = UUID() }
    }

    public var cache: EncryptedVault? {
        get { storedCache }
        set {
            if !adopting, storedCache != newValue { invalidateAuthorization() }
            storedCache = newValue
            accessRevision = UUID()
            #if os(macOS)
            accountChanged?(cache.flatMap { try? VaultBinding($0) })
            hasSavedVault = cache != nil
            rememberAccount()
            #endif
        }
    }
    #if os(macOS)
    /// False when no cache is on disk: a first launch or after sign-out. A cache that
    /// exists but cannot be read still counts, so unlock can report the problem.
    public private(set) var hasSavedVault = false
    var savedServer: String? { cache?.server ?? preferences?.string(forKey: "vault.server") }
    var savedEmail: String? { cache?.email ?? preferences?.string(forKey: "vault.email") }

    private func rememberAccount() {
        // Unlock can reload a revoked cache retained for pending edits.
        guard let preferences, let cache, !revocations.blocked(cache) else { return }
        preferences.set(cache.server, forKey: "vault.server")
        preferences.set(cache.email, forKey: "vault.email")
    }
    #endif
    public var isUnlocked = false { didSet { sshStateChanged?(); unlockStateChanged?() } }
    public private(set) var sshKeys: [VaultSSHKey] = []
    @ObservationIgnored public var sshKeysLoaded: (([VaultSSHKeyMaterial]) -> Void)?
    #if DEBUG
    /// Public bridge fixtures only: list a generated test key without an SDK session.
    public func prepareDemoSSHKeys(_ keys: [VaultSSHKey]) { sshKeys = keys }
    #endif
    @ObservationIgnored public var sshStateChanged: (() -> Void)?
    /// The Mac session owner follows every unlock/lock, including provider and server locks.
    @ObservationIgnored public var unlockStateChanged: (() -> Void)?
    public private(set) var isUnlocking = false { didSet { unlockStateChanged?() } }
    public var isRequestingCameraPermission = false
    public var busy = false {
        didSet {
            if busy { cancelSync(); serverRevision = nil }
            else if refreshAfterConflict {
                refreshAfterConflict = false
                Task { await sync() }
            }
        }
    }
    public var error: String?
    public var twoFactorProviders: [Int] = []
    public var skippedCount = 0
    private struct ItemGrant: Equatable {
        let session: UUID
        let revision: String?
        let reprompt: UInt8?
        let requiresPassword: Bool
        let visible: Bool
        let viewPassword: Bool?
        let organization: String?

        init(_ item: VaultItem, session: UUID) {
            self.session = session
            revision = item.cipherRevision
            reprompt = item.repromptPolicy
            requiresPassword = item.requiresMasterPassword
            visible = item.canViewSecrets
            viewPassword = item.viewPassword
            organization = item.organizationID
        }
    }
    private var authorizedItems: [String: ItemGrant] = [:]
    private func hasGrant(_ item: VaultItem) -> Bool {
        authorizedItems[item.id] == ItemGrant(item, session: generation)
    }

    private func grantAccess(_ id: String) {
        guard let item = items.first(where: { $0.id == id }), item.canViewSecrets else { return }
        authorizedItems[id] = ItemGrant(item, session: generation)
    }
    @ObservationIgnored private var repromptAttempts: [String: UUID] = [:]

    public private(set) var passwordHealth: PasswordHealth.Report?
    private(set) var checkingPasswordHealth = false
    public private(set) var passwordHealthRevision = UUID()
    @ObservationIgnored private var passwordHealthTask: Task<PasswordHealth.Report, Error>?

    private func invalidatePasswordHealth() {
        passwordHealthTask?.cancel(); passwordHealthTask = nil
        passwordHealth = nil; checkingPasswordHealth = false; passwordHealthRevision = UUID()
    }
    public func refreshPasswordHealth() async {
        guard isUnlocked, !checkingPasswordHealth, passwordHealth == nil else { return }
        let revision = passwordHealthRevision
        let inputs = items.compactMap(PasswordHealth.Input.init)
        let excluded = items.filter(\.isLogin).count - inputs.count
        checkingPasswordHealth = true
        let task = Task.detached(priority: .utility) { try PasswordHealth.analyze(inputs, excluded: excluded) }
        passwordHealthTask = task
        let result = try? await task.value
        guard isUnlocked, revision == passwordHealthRevision else { return }
        passwordHealthTask = nil; checkingPasswordHealth = false
        passwordHealth = result
    }

    /// In-memory policy for list filtering and continuing a write we already
    /// submitted. Never use this alone to release a credential.
    public func hasItemAccess(_ item: VaultItem) -> Bool {
        guard isUnlocked, item.canViewSecrets, item.deletedAt == nil else { return false }
        if let current = items.first(where: { $0.id == item.id }) {
            return current.canViewSecrets && (!current.requiresMasterPassword || hasGrant(current))
        }
        guard let pending = pendingChange(for: item.id) else { return false }
        return pending.existingID == nil && pending.state == .queued &&
            pending.item.presentationID == item.presentationID && !item.requiresMasterPassword
    }

    public func canReveal(_ item: VaultItem) -> Bool {
        guard hasItemAccess(item) else { return false }
        if let pending = pendingChange(for: item.id), pending.item.presentationID == item.presentationID {
            return canReviewPending(pending)
        }
        guard items.contains(where: { $0.presentationID == item.presentationID && $0.id == item.id }) else { return false }
        return canReleaseMainAppSecrets()
    }

    public func copyCredential(_ value: String, from item: VaultItem, lifetime: TimeInterval,
                        copy: (String, TimeInterval) -> Void) {
        guard canReveal(item) else { return }
        copy(value, lifetime)
    }

    public func handOffDatabase(_ item: VaultItem, copy: (String, TimeInterval) -> Void, open: (URL) -> Void) {
        guard canReveal(item), let current = items.first(where: { $0.presentationID == item.presentationID }) else { return }
        current.database?.handOff(name: current.name, copy: copy, open: open)
    }

    public func revokeItemAccess(_ itemID: String) {
        authorizedItems.removeValue(forKey: itemID)
        repromptAttempts.removeValue(forKey: itemID)
    }

    public func authorizeItem(_ itemID: String, password: String) async -> Bool {
        #if VAULT_STUDIO
        guard isUnlocked, studioPassword(password) else { return false }
        grantAccess(itemID); return true
        #endif
        guard !busy, isUnlocked, let client, let cache,
              items.contains(where: { $0.id == itemID && $0.canViewSecrets && $0.requiresMasterPassword }) else { return false }
        busy = true
        let operation = generation
        let attempt = UUID()
        authorizedItems.removeValue(forKey: itemID)
        repromptAttempts[itemID] = attempt
        defer {
            busy = false
            if repromptAttempts[itemID] == attempt { repromptAttempts.removeValue(forKey: itemID) }
        }
        do {
            // SDK checks the supplied password against this unlocked account's key.
            // Discard its returned authorization hash; never persist it.
            _ = try await client.auth().validatePasswordUserKey(password: password, encryptedUserKey: cache.encryptedKey)
            guard operation == generation, repromptAttempts[itemID] == attempt, canReleaseCredentials() else { return false }
            grantAccess(itemID)
            return true
        } catch { return false }
    }

    public var autoFillIndexStatus = "Unlock Vault to refresh verification-code suggestions."
    @ObservationIgnored let updatesAutoFillIndex: Bool
    @ObservationIgnored private let recovery: VaultWriteRecovery
    @ObservationIgnored private let pendingStore: VaultPendingStore
    @ObservationIgnored private let snapshotURL: URL?
    @ObservationIgnored private var snapshotStamp: VaultStorage.SnapshotStamp?
    @ObservationIgnored private(set) var checkingSnapshot = false
    private var ownsWriteMarker = false
    @ObservationIgnored private let loadCache: () throws -> EncryptedVault?
    @ObservationIgnored private let persistCache: (EncryptedVault) throws -> Void
    @ObservationIgnored private let credentials: VaultCredentials
    @ObservationIgnored private let requiresDiskCache: Bool
    @ObservationIgnored private let revocations: VaultRevocations
    @ObservationIgnored private var revocationObserver: VaultRevocationObserver?
    @ObservationIgnored private var sessionBinding: VaultBinding?
    @ObservationIgnored private var accountEpoch: UUID?
    @ObservationIgnored private let apiFactory: (String) throws -> VaultAPI
    @ObservationIgnored private let notificationFactory: () -> any VaultNotificationConnection
    @ObservationIgnored private let readScope: VaultReadScope
    @ObservationIgnored private var decryptionTask: Task<VaultReader.Result, Error>?
    @ObservationIgnored private let preferences: UserDefaults?
    @ObservationIgnored private let revokeSafariSession: (() -> Void)?
    public var biometricEnabled = false
    @ObservationIgnored private var client: Client?
    @ObservationIgnored private var accessToken: String?
    @ObservationIgnored private var generation = UUID()
    public var sessionGeneration: UUID { generation }
    public var unlockedSessionID: UUID? { isUnlocked ? generation : nil }
    @ObservationIgnored private var unlockOwner: VaultUnlockRequest?
    @ObservationIgnored private var approvalRequests: [ObjectIdentifier: VaultUnlockRequest] = [:]
    @ObservationIgnored public var readUnlockKey: @Sendable (LAContext?, String, @Sendable (Bool) -> Void) throws -> String? = { context, reason, evaluation in
        try VaultKeychain.read("unlockKey", biometric: true, reason: reason, context: context, evaluationChanged: evaluation)
    }
    @ObservationIgnored var codeSuggestionsEnabled: @MainActor () async -> Bool = { await AutoFillIndex.isEnabled() }
    @ObservationIgnored var replaceCodeSuggestions: @MainActor ([VaultItem]) async throws -> String = {
        try await AutoFillIndex.replace(items: $0)
    }
    @ObservationIgnored private let clearCodeSuggestions: @MainActor (Bool) async throws -> Void
    @ObservationIgnored private(set) var scheduledIndexUpdate: Task<Void, Never>?
    @ObservationIgnored private var indexTask: Task<Void, Error>?
    @ObservationIgnored private var indexCleanupMarker: String?
    @ObservationIgnored private let localPreferences: UserDefaults?

    #if DEBUG
    var hasIsolatedPreferenceDefaults: Bool {
        preferences == nil && localPreferences == nil && revokeSafariSession == nil
    }
    #endif

    /// Apps and extensions use this. The full initializer, with replaceable storage, network
    /// and credentials, stays internal so only this module and its tests can swap them.
    public convenience init(updatesAutoFillIndex: Bool, readScope: VaultReadScope = .fullVault) {
        self.init(updatesAutoFillIndex: updatesAutoFillIndex, readScope: readScope, recovery: VaultWriteRecovery())
    }

    #if DEBUG
    /// The made-up account for `VAULT_UI_DEMO=1`. It never reads or writes the live cache or Keychain.
    public static func demo(account: EncryptedVault, directory: URL, offlineOnly: Bool) -> VaultSession {
        VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {},
                     recovery: VaultWriteRecovery(directory: directory),
                     apiFactory: { server in
                         if offlineOnly { throw VaultError.message("This is a public layout fixture. Network access is disabled.") }
                         return try VaultAPI(server: server)
                     },
                     loadCache: { account }, persistCache: { _ in }, refreshToken: { nil })
    }
    #endif

    init(updatesAutoFillIndex: Bool = true,
         preferences: UserDefaults? = VaultSession.isTestHost ? nil : UserDefaults(suiteName: VaultStorage.group),
         revokeSafariSession: (() -> Void)? = VaultSession.isTestHost ? nil : { SafariSessionRevocation.revoke() },
         readScope: VaultReadScope = .fullVault, recovery: VaultWriteRecovery = VaultWriteRecovery(),
         pendingStoreLimit: Int = VaultPendingStore.defaultLimit,
         readPending: @escaping (URL) throws -> Data = { try Data(contentsOf: $0) },
         apiFactory: @escaping (String) throws -> VaultAPI = { try VaultAPI(server: $0) },
         loadCache: (() throws -> EncryptedVault?)? = nil, snapshotURL: URL? = nil,
         persistCache: @escaping (EncryptedVault) throws -> Void = { try VaultStorage.save($0) },
         refreshToken: (() throws -> String?)? = nil, credentials: VaultCredentials? = nil,
         notificationFactory: @escaping () -> any VaultNotificationConnection = { VaultNotifications() },
         localPreferences: UserDefaults? = VaultSession.isTestHost ? nil : .standard,
         clearCodeSuggestions: @escaping @MainActor (Bool) async throws -> Void = { try await AutoFillIndex.clear(force: $0) }) {
        self.localPreferences = localPreferences
        self.clearCodeSuggestions = clearCodeSuggestions
        self.revokeSafariSession = revokeSafariSession
        self.preferences = preferences
        biometricEnabled = preferences?.bool(forKey: "biometricEnabled") ?? false
        // Only the initial desktop load can import a legacy cache. Cleanup and
        // all later checks must see an absent shared file as absent.
        self.snapshotURL = snapshotURL ?? (loadCache == nil ? try? VaultStorage.cacheURL() : nil)
        self.loadCache = loadCache ?? { try VaultStorage.loadSharedWithoutMigration() }
        self.persistCache = persistCache
        self.revocations = VaultRevocations(directory: recovery.directory)
        self.pendingStore = VaultPendingStore(directory: recovery.directory, limit: pendingStoreLimit, read: readPending)
        // Read-only fixture sessions must never write through to the live Keychain.
        self.requiresDiskCache = refreshToken == nil
        self.credentials = credentials ?? refreshToken.map {
            VaultCredentials(read: $0, save: { _ in }, delete: { _ in }, deleteCache: {})
        } ?? .live
        self.recovery = recovery; self.apiFactory = apiFactory; self.notificationFactory = notificationFactory
        self.readScope = readScope
        self.updatesAutoFillIndex = updatesAutoFillIndex
        #if os(macOS)
        if Bundle.main.object(forInfoDictionaryKey: "VaultLegacyCacheMigration") as? Bool == true,
           let preferences, preferences.object(forKey: "biometricEnabled") == nil {
            biometricEnabled = UserDefaults(suiteName: "9SVJ4SYB9B.com.nckrtl.vault")?.bool(forKey: "biometricEnabled") ?? false
            preferences.set(biometricEnabled, forKey: "biometricEnabled")
        }
        #endif
        revocationObserver = VaultRevocationObserver { [weak self] in self?.checkRevocation() }
        do {
            if try revocations.state()?.pendingKeychainCleanup != nil {
                try recovery.withCredentialsIfAvailable { try retryKeychainCleanup() }
            }
        } catch { /* Leave the obligation for the next launch or login. */ }
        do {
            let initialLoad = loadCache ?? { try VaultStorage.load() }
            if let stored = try initialLoad() {
                if revocations.blocked(stored) {
                    requireSignIn()
                    // Retry cleanup if protected files or Keychain were unavailable at logout.
                    if let lease = try? recovery.acquire() {
                        defer { lease.release() }
                        if let current = try? self.loadCache(), let binding = try? VaultBinding(stored),
                           (try? VaultBinding(current)) == binding, (try? revocations.isMarked(current)) == true {
                            do {
                                try recovery.withCredentialsIfAvailable {
                                    try invalidateCredentials(for: binding, canDeleteCache: true)
                                }
                            } catch { /* Keep the marked cache until cleanup is durable. */ }
                        }
                    }
                } else { cache = stored }
            }
        }
        catch {
            self.error = ((error as? VaultCacheLoadError) ?? .unreadable).localizedDescription
            #if os(macOS)
            hasSavedVault = true
            #endif
        }
        #if os(macOS)
        if cache != nil { hasSavedVault = true }
        rememberAccount()
        #endif
        // A previous process may already have deleted the cache and credentials.
        retryPendingIndexCleanup()
    }

    private func requireSignIn() {
        lock()
        cache = nil
        biometricEnabled = false
        syncIssue = .signInRequired
        error = "Your session ended. Sign in again to unlock Vault."
    }

    public func checkRevocation() {
        if let cache, revocations.blocked(cache) {
            requireSignIn()
            retryPendingIndexCleanup()
        } else if sessionBinding != nil {
            _ = canReleaseMainAppSecrets()
        }
    }

    /// Health probes and thumbnails check markers and file metadata only.
    public func checkExternalStatus() -> Bool {
        if let cache, revocations.blocked(cache) {
            requireSignIn()
            retryPendingIndexCleanup()
            return false
        }
        checkForDurableChanges()
        guard isUnlocked, !ownsWriteMarker, !recovery.required else { return false }
        if let snapshotURL { return snapshotStamp != nil && (try? VaultStorage.SnapshotStamp(snapshotURL)) == snapshotStamp }
        return true
    }

    private func canReleaseMainAppSecrets() -> Bool {
        #if VAULT_STUDIO
        return isUnlocked
        #else
        guard isUnlocked, !ownsWriteMarker else { return false }
        guard canReleaseCredentials() else {
            if isUnlocked {
                // Limited provider sessions issue no secrets until reconciliation.
                // Expire their offers while preserving their request lifecycle.
                if readScope.isLimited { invalidateAuthorization() }
                else { lock() }
            }
            return false
        }
        return true
        #endif
    }

    /// The idle timer checks small markers and file metadata only. An atomic
    /// replacement changes the inode even if its length and timestamp match.
    /// Final release always revalidates the actual bytes synchronously.
    public func checkForDurableChanges() {
        guard isUnlocked, let cache, let accountEpoch else { return }
        guard !revocations.blocked(cache), (try? revocations.state()?.epoch) == accountEpoch else {
            requireSignIn()
            retryPendingIndexCleanup()
            return
        }
        guard !ownsWriteMarker else { return }
        guard !recovery.required else {
            if readScope.isLimited { invalidateAuthorization() } else { lock() }
            return
        }
        guard let snapshotURL, !checkingSnapshot else { return }
        guard let stamp = try? VaultStorage.SnapshotStamp(snapshotURL) else { lock(); return }
        guard stamp != snapshotStamp else { return }
        let revision = storageRevision
        checkingSnapshot = true
        Task {
            defer { checkingSnapshot = false }
            let matches = await Task.detached(priority: .userInitiated) {
                guard let disk = try? VaultStorage.loadSharedWithoutMigration(from: snapshotURL) else { return false }
                return disk.sameContents(as: cache)
            }.value
            guard revision == storageRevision, isUnlocked, !ownsWriteMarker else { return }
            guard matches, (try? VaultStorage.SnapshotStamp(snapshotURL)) == stamp, !recovery.required else {
                lock()
                return
            }
            snapshotStamp = stamp
        }
    }

    /// The notification is just a wakeup. Check the shared files synchronously
    /// at delivery too, including when a provider missed every notification.
    public func canReleaseCredentials() -> Bool {
        guard !ownsWriteMarker, snapshotIsCurrent() else { return false }
        // Even if another process clears the marker before the next idle
        // check, a previously offered credential must not become usable again.
        guard !recovery.required else {
            invalidateAuthorization()
            return false
        }
        return true
    }

    private func snapshotIsCurrent() -> Bool {
        guard isUnlocked else { return false }
        #if DEBUG
        // Browser UI fixtures have no SDK client, secret store or durable account.
        if !requiresDiskCache, client == nil, sessionBinding == nil { return true }
        #endif
        do {
            guard let cache, let sessionBinding, let accountEpoch,
                  try VaultBinding(cache) == sessionBinding else { throw VaultSyncIssue.signInRequired }
            guard !revocations.blocked(cache), try revocations.state()?.epoch == accountEpoch else {
                throw VaultSyncIssue.signInRequired
            }
            if let disk = try loadCache() {
                guard try VaultBinding(disk) == sessionBinding, disk.encryptedKey == cache.encryptedKey,
                      disk.encryptedPrivateKey == cache.encryptedPrivateKey else { throw VaultSyncIssue.signInRequired }
                if disk.sync != cache.sync { return false }
            } else if requiresDiskCache { throw VaultSyncIssue.signInRequired }
            return true
        } catch {
            requireSignIn()
            return false
        }
    }

    /// A view can outlive an account change. Resolve its selection again in
    /// the authenticated session instead of returning the view's password.
    public func autoFillLogin(id: String, services: [String]) -> VaultItem? {
        guard canReleaseCredentials(), let item = items.first(where: { $0.id == id }),
              item.isLogin, item.deletedAt == nil, item.canViewSecrets, !item.requiresMasterPassword,
              DomainMatcher.matches(item, services: services) else { return nil }
        return item
    }

    /// The desktop can sign for a locked extension. Bind its response to the
    /// shared epoch, account and encrypted snapshot for a final check on arrival.
    public struct ProviderReceipt: Codable, Sendable {
        let epoch: UUID
        let account: Data
        let snapshot: Data
        public let reviewed: ReviewedItemRef?

        static func digest(_ cache: EncryptedVault) -> Data {
            var hash = SHA256()
            hash.update(data: Data(SHA256.hash(data: Data(cache.encryptedKey.utf8))))
            hash.update(data: Data(SHA256.hash(data: Data(cache.encryptedPrivateKey.utf8))))
            hash.update(data: cache.sync)
            return Data(hash.finalize())
        }
    }

    func providerReceipt(itemID: String? = nil) -> ProviderReceipt? {
        guard canReleaseCredentials(), let accountEpoch, let sessionBinding, let cache else { return nil }
        // The account epoch is the generation shared by the app and its extension.
        let reviewed: ReviewedItemRef?
        if let itemID {
            guard let cipher = try? cache.response().ciphers.first(where: { $0.id == itemID }) else { return nil }
            reviewed = .init(sessionGeneration: accountEpoch, itemID: itemID, revisionDate: cipher.revisionDate)
        } else { reviewed = nil }
        return ProviderReceipt(epoch: accountEpoch, account: sessionBinding.fingerprint,
                               snapshot: ProviderReceipt.digest(cache), reviewed: reviewed)
    }

    public func acceptsProviderReceipt(_ receipt: ProviderReceipt?) -> Bool {
        guard let receipt, let disk = try? loadCache(), !revocations.blocked(disk),
              (try? VaultBinding(disk).fingerprint) == receipt.account, ProviderReceipt.digest(disk) == receipt.snapshot,
              (try? revocations.state()?.epoch) == receipt.epoch, !recovery.required else { return false }
        guard let ref = receipt.reviewed else { return true }
        return ref.sessionGeneration == receipt.epoch && (try? disk.response().ciphers.contains {
            $0.id == ref.itemID && $0.revisionDate == ref.revisionDate
        }) == true
    }

    /// Missing profile keys are allowed on older servers. A supplied key must
    /// belong to this login. Use the same durable boundary as refresh rejection,
    /// retaining the encrypted cache and any locally queued edits.
    func validateProfile(_ profile: SyncResponse.Profile, for snapshot: EncryptedVault) async throws {
        guard let binding = sessionBinding, let epoch = accountEpoch, binding.epoch == snapshot.epoch else {
            throw CancellationError()
        }
        guard profile.id == binding.accountID,
              profile.key == nil || profile.key == snapshot.encryptedKey,
              profile.privateKey == nil || profile.privateKey == snapshot.encryptedPrivateKey else {
            await revoke(snapshot, epoch: epoch, retainCache: true)
            if sessionBinding == binding { requireSignIn() }
            syncIssue = .accountChanged
            throw VaultSyncIssue.accountChanged
        }
    }

    private func revoke(_ snapshot: EncryptedVault, epoch: UUID?, submitted: String? = nil,
                        refreshRevision: UUID? = nil, retainCache: Bool = false) async {
        do {
            try await recovery.withCredentials {
                let binding = try VaultBinding(snapshot)
                // This boundary survives an ordinary lock. A new login or a rotated
                // token wins even if the server reply was already queued.
                guard let epoch, let state = try revocations.state(), state.epoch == epoch,
                      submitted == nil || state.refreshRevision == refreshRevision else { return }
                let canDeleteCache: Bool
                do {
                    if let disk = try loadCache() {
                        guard try VaultBinding(disk) == binding else { return }
                    } else if requiresDiskCache { return }
                    canDeleteCache = !retainCache
                } catch { canDeleteCache = false }
                if let submitted, requiresDiskCache,
                   (try? credentials.matches(binding.fingerprint, submitted: submitted)) == false { return }
                // A protected Keychain may be unreadable. A confirmed rejection
                // still blocks offline unlock. Deletion waits for proof of ownership.
                defer { requireSignIn(); VaultRevocationObserver.post() }
                do { try revocations.revoke(snapshot) }
                catch { try recovery.mark() }
                try invalidateCredentials(for: binding, canDeleteCache: canDeleteCache)
            }
        } catch {
            // Keep the encrypted cache if cleanup intent could not be recorded.
            requireSignIn()
        }
    }

    /// Called only under the credential lock. Login must drain this obligation
    /// before replacing either record. Delete the bound token last so that a
    /// failed biometric deletion retains the ownership proof for the next retry.
    private func retryKeychainCleanup(confirmed: VaultBinding? = nil) throws {
        guard var state = try revocations.state(), let target = state.pendingKeychainCleanup else { return }
        let owner = try confirmed ?? loadCache().map(VaultBinding.init)
        guard owner == nil || owner?.fingerprint == target,
              try credentials.matches(target, legacyOwner: owner) else { throw VaultSyncIssue.signInRequired }
        try credentials.delete("unlockKey")
        try credentials.delete("refreshToken")
        guard credentials.coversLegacyGroup else { throw VaultSyncIssue.signInRequired }
        state.pendingKeychainCleanup = nil
        try revocations.save(state)
    }

    private func invalidateCredentials(for binding: VaultBinding, canDeleteCache: Bool) throws {
        let state = VaultRevocations.AccountState(pendingKeychainCleanup: binding.fingerprint)
        try revocations.save(state)
        scheduleIndexCleanup()
        do { try retryKeychainCleanup(confirmed: binding) }
        catch { /* The independent marker remains even if we delete the cache below. */ }
        preferences?.set(false, forKey: "biometricEnabled")
        clearAccountMetadata()
        // Keep both files when we cannot determine whether there are pending edits.
        if canDeleteCache, try pendingStore.load()?.isEmpty != false { try credentials.deleteCache() }
    }

    private func scheduleIndexCleanup() {
        preferences?.set(UUID().uuidString, forKey: AutoFillIndex.pendingCleanupKey)
        retryPendingIndexCleanup()
    }

    private func clearAccountMetadata() {
        preferences?.removeObject(forKey: "vault.server")
        preferences?.removeObject(forKey: "vault.email")
        WebsiteLoginPreference.clear(in: preferences)
        if let preferences { RecentPasswordSelection.invalidate(in: preferences) }
        if let localPreferences { RecentPasswordSelection.clear(defaults: localPreferences) }
    }

    public func retryPendingIndexCleanup() {
        guard updatesAutoFillIndex, let preferences, let marker = preferences.string(forKey: AutoFillIndex.pendingCleanupKey),
              marker != indexCleanupMarker else { return }
        // Cancellation cannot retract a replacement already sent to Apple.
        // Always wait for it (or an earlier removal) before removing identities.
        let previous = indexTask
        if indexCleanupMarker == nil { previous?.cancel() }
        indexCleanupMarker = marker
        indexTask = Task { [clearCodeSuggestions, weak self] in
            defer {
                if self?.indexCleanupMarker == marker {
                    self?.indexCleanupMarker = nil
                    self?.indexTask = nil
                }
            }
            _ = await previous?.result
            try await clearCodeSuggestions(true)
            if preferences.string(forKey: AutoFillIndex.pendingCleanupKey) == marker {
                preferences.removeObject(forKey: AutoFillIndex.pendingCleanupKey)
            }
        }
    }

    private func refreshToken(for cache: EncryptedVault) async throws -> String? {
        // The first read of a legacy token can migrate it into a bound record.
        let operation = generation
        return try await recovery.withCredentials {
            guard generation == operation else { throw CancellationError() }
            return try currentRefreshToken(for: cache)
        }
    }

    private func currentRefreshToken(for cache: EncryptedVault) throws -> String? {
        guard let sessionBinding, let accountEpoch else { throw VaultSyncIssue.signInRequired }
        _ = try refreshState(for: cache, binding: sessionBinding, epoch: accountEpoch)
        return try credentials.refreshToken(for: cache)
    }

    private func refreshState(for cache: EncryptedVault, binding: VaultBinding, epoch: UUID) throws -> VaultRevocations.AccountState {
        guard !revocations.blocked(cache), let state = try revocations.state(), state.epoch == epoch,
              state.pendingKeychainCleanup == nil, try binding == VaultBinding(cache) else { throw VaultSyncIssue.signInRequired }
        if let disk = try loadCache() {
            guard try VaultBinding(disk) == binding, disk.encryptedKey == cache.encryptedKey,
                  disk.encryptedPrivateKey == cache.encryptedPrivateKey
            else { throw VaultSyncIssue.signInRequired }
        } else if requiresDiskCache { throw VaultSyncIssue.signInRequired }
        return state
    }

    func authenticatedAPI(for cache: EncryptedVault) throws -> VaultAPI {
        let api = try apiFactory(cache.server)
        guard try api.base.absoluteString == VaultAPI.canonicalServer(cache.server) else { throw VaultSyncIssue.signInRequired }
        let operation = generation
        api.validateSession = { [weak self] in
            guard let self, operation == self.generation else { throw CancellationError() }
            _ = try await self.refreshToken(for: cache)
        }
        return api
    }

    // A foreground write can preempt sync while the identity server is
    // rotating the token. Join the existing exchange for this session instead
    // of submitting the retiring credential a second time.
    @ObservationIgnored private var rotation: (id: UUID, session: UUID, epoch: UUID, task: Task<TokenResponse, Error>)?

    private func refreshSession(api: VaultAPI, cache: EncryptedVault) async throws -> TokenResponse {
        let operation = generation
        try Task.checkCancellation()
        guard let epoch = accountEpoch else { throw VaultSyncIssue.signInRequired }
        if let rotation, rotation.epoch == epoch {
            if rotation.session == operation {
                let result = try await rotation.task.value
                guard generation == operation, !Task.isCancelled else { throw CancellationError() }
                return result
            }
            // A rapid re-unlock can precede the previous rotation's reply.
            // Wait for persistence, then use a new access token for this unlock.
            _ = await rotation.task.result
            guard generation == operation, !Task.isCancelled else {
                throw CancellationError()
            }
            return try await refreshSession(api: api, cache: cache)
        }
        let id = UUID()
        // This unstructured task owns the bounded HTTP transfer and compare-
        // and-swap. Cancelling its waiter must never drop a rotated token.
        let task = Task {
            defer { if rotation?.id == id { rotation = nil } }
            guard operation == generation else { throw CancellationError() }
            return try await rotateToken(api: api, cache: cache)
        }
        rotation = (id, operation, epoch, task)
        let result = try await task.value
        guard generation == operation, !Task.isCancelled else { throw CancellationError() }
        return result
    }

    private func rotateToken(api: VaultAPI, cache: EncryptedVault) async throws -> TokenResponse {
        let operation = generation
        guard let epoch = accountEpoch, let binding = sessionBinding else { throw VaultSyncIssue.signInRequired }
        // Other processes have independent access tokens. Read the current
        // refresh token only after the previous exchange has committed its CAS.
        let lease = try await recovery.acquireRefresh(for: binding)
        defer { lease.release() }
        guard operation == generation else { throw CancellationError() }
        let (token, revision) = try await recovery.withCredentials {
            guard operation == generation else { throw CancellationError() }
            let state = try refreshState(for: cache, binding: binding, epoch: epoch)
            guard let token = try credentials.refreshToken(for: cache) else { throw VaultSyncIssue.signInRequired }
            return (token, state.refreshRevision)
        }
        let result: TokenResponse
        do { result = try await api.refresh(token) }
        catch is RefreshRevoked {
            await revoke(cache, epoch: epoch, submitted: token, refreshRevision: revision)
            throw VaultSyncIssue.signInRequired
        }
        // A lock discards the access token, but the server may already have
        // retired the submitted refresh token. Commit only to its original owner.
        try await recovery.withCredentials {
            var state = try refreshState(for: cache, binding: binding, epoch: epoch)
            guard state.refreshRevision == revision else { throw CancellationError() }
            let matches = try requiresDiskCache
                ? credentials.matches(binding.fingerprint, submitted: token)
                : credentials.refreshToken(for: cache) == token
            guard matches else { throw CancellationError() }
            if let rotated = result.refresh_token, !rotated.isEmpty, rotated != token {
                try credentials.store(rotated, for: cache)
                state.refreshRevision = UUID()
                try revocations.save(state)
            }
        }
        guard operation == generation, !Task.isCancelled else { throw CancellationError() }
        return result
    }

    private func makeClient() -> Client {
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        return client
    }

    public func login(server: String, email: String, password: String, code: String, provider: Int) async {
        #if VAULT_STUDIO
        guard studioPassword(password) else { return }
        cache = studioAccount()
        twoFactorProviders = []; isUnlocked = true; error = nil
        studioAction("Signed in to the demo vault"); return
        #endif
        guard !busy else { return }
        busy = true; error = nil
        let operation = generation
        defer { busy = false }
        do {
            let lease = try recovery.acquire()
            defer { lease.release() }
            let api = try apiFactory(server)
            defer { api.close() }
            let email = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let kdf = try await api.prelogin(email: email)
            let saved = try loadCache() ?? cache
            if let saved, saved.email.lowercased() == email,
               try VaultAPI.canonicalServer(saved.server) == api.base.absoluteString {
                try kdf.requireNoDowngrade(from: saved.kdf)
            }
            let client = makeClient()
            let hash = try await client.auth().hashPassword(email: email, password: password,
                                                           kdfParams: kdf.sdkValue(), purpose: .serverAuthorization)
            let tokens = try await api.login(email: email, hash: hash, code: code, provider: provider)
            let raw = try await api.sync(token: tokens.access_token)
            let response = try await Self.decodeSync(raw)
            guard let key = response.profile.key ?? tokens.Key,
                  let privateKey = response.profile.privateKey ?? tokens.PrivateKey else {
                throw VaultError.message("The server did not return the encrypted account keys.")
            }
            let vault = EncryptedVault(version: 1, server: api.base.absoluteString, email: email, kdf: kdf,
                                       encryptedKey: key, encryptedPrivateKey: privateKey, sync: raw, syncedAt: Date(), epoch: UUID())
            try await initialize(client, vault: vault, userID: response.profile.id, password: password)
            guard operation == generation else { return }
            let result = try await decrypt(client, vault: vault, response: response)
            guard operation == generation else { return }
            let pending = try pendingStore.load(migratingFor: vault)
            try pending?.validateAccount(vault: vault)
            // A master password or KDF change keeps the queue; a rotated user key cannot open it.
            let pendingKey = try await checkPendingKey(pending, vault: vault, client: client)
            guard operation == generation else { return }
            let binding = try VaultBinding(vault)
            let replacing = saved.map { (try? VaultBinding($0).sameAccount(as: binding)) != true } ?? false
            if replacing, pending == nil { try pendingStore.clearIfEmpty() }
            try await recovery.withCredentials {
                guard operation == generation else { throw CancellationError() }
                try retryKeychainCleanup()
                try credentials.delete("unlockKey")
                preferences?.set(false, forKey: "biometricEnabled")
                biometricEnabled = false
                // Persist removal intent before the cache can identify a new account.
                if replacing { scheduleIndexCleanup() }
                try persistCache(vault)
                defer { VaultRevocationObserver.post() }
                if replacing { clearAccountMetadata() }
                do {
                    let state = VaultRevocations.AccountState()
                    try revocations.save(state)
                    accountEpoch = state.epoch
                    try credentials.store(tokens.refresh_token, for: vault)
                    if let pendingKey { try pendingStore.rewrap(pendingKey) }
                    try clearWriteMarker()
                    try revocations.clear(vault)
                } catch {
                    requireSignIn()
                    throw error
                }
            }
            sessionBinding = binding
            clearReviewFlagsIfReconciled()
            // A fresh sign-in is owned by no unlock request, so a stale request cannot lock it.
            unlockOwner = nil
            generation = UUID()
            invalidateAuthorization()
            authorizedItems.removeAll()
            self.client = client; accessToken = tokens.access_token
            isUnlocked = true; adopt(vault, result); twoFactorProviders = []
            await refreshPendingChanges()
            syncIssue = nil; lastSyncCheck = .now; automaticSyncFailures = 0
            scheduleCodeSuggestions()
        } catch let requirement as TwoFactorRequired {
            if operation == generation {
                twoFactorProviders = requirement.providers
                error = requirement.providers.contains(0)
                    ? "Enter the code from your authenticator, then sign in again."
                    : "This account requires a verification method not yet supported by Vault."
            }
        } catch { if operation == generation { self.error = safeMessage(error) } }
    }

    #if os(macOS)
    /// A failed launch read can leave a saved vault without an in-memory
    /// snapshot. Resolve that before choosing a browser authentication panel.
    public func prepareUnlockCache() -> Bool {
        if cache != nil { return true }
        guard syncIssue != .signInRequired else { return false }
        do {
            guard let stored = try loadCache() else {
                error = VaultCacheLoadError.missingMessage
                return false
            }
            guard !revocations.blocked(stored) else { requireSignIn(); return false }
            cache = stored
            return true
        } catch {
            self.error = ((error as? VaultCacheLoadError) ?? .unreadable).localizedDescription
            return false
        }
    }

    @ObservationIgnored var beginActivity: MacActivityAssertion.Begin = MacActivityAssertion.init(reason:)
    #if DEBUG
    @ObservationIgnored var unlockDecryptionStarted: (() async -> Void)?
    #endif
    #endif

    /// `reason` names who asks in the Touch ID prompt, such as "unlock Vault for Ghostty".
    @discardableResult
    public func unlock(password: String? = nil, reason: String = "Unlock Vault",
                request: VaultUnlockRequest? = nil) async -> Bool {
        #if VAULT_STUDIO
        guard request?.isValid != false, password == nil || studioPassword(password!) else { return false }
        isUnlocked = true; error = nil; studioAction("Demo vault unlocked"); return true
        #endif
        guard !busy, request?.isValid != false, !Task.isCancelled else { return false }
        #if os(macOS)
        let activity = beginActivity("Unlock Vault")
        defer { activity.end() }
        guard prepareUnlockCache(), let stored = cache else { return false }
        #else
        guard let stored = cache else { return false }
        #endif
        guard !revocations.blocked(stored) else { requireSignIn(); return false }
        var cache = stored
        busy = true; isUnlocking = true; error = nil
        let operation = generation
        // Own the session only while this unlock runs or after it succeeds.
        let previousOwner = unlockOwner
        unlockOwner = request
        var succeeded = false
        defer {
            if let request, (!request.isValid || Task.isCancelled), unlockOwner === request { revokeUnlock() }
            if !succeeded, let request, unlockOwner === request { unlockOwner = isUnlocked ? previousOwner : nil }
            #if os(macOS)
            request?.endAuthenticationAttempt()
            if let request, request.continuesWithoutBrowser { stopObservingLock(for: request) }
            #endif
            isUnlocking = false; busy = false
        }
        do {
            let lease = try recovery.acquire()
            defer { lease.release() }
            // Another provider process may have saved since this session loaded.
            if let latest = try loadCache() {
                guard latest.epoch == stored.epoch, latest.server == stored.server, latest.email == stored.email else {
                    self.cache = latest
                    throw VaultSyncIssue.signInRequired
                }
                if latest.syncedAt >= stored.syncedAt { cache = latest }
            } else if requiresDiskCache {
                requireSignIn()
                return false
            }
            guard !revocations.blocked(cache) else { requireSignIn(); return false }
            let snapshot = cache
            let responseTask = Task.detached(priority: .userInitiated) { try snapshot.response() }
            defer { responseTask.cancel() }
            let needsRecovery = recovery.required
            let client = makeClient()
            var response: SyncResponse
            if let password {
                response = try await responseTask.value
                guard operation == generation, !Task.isCancelled, request?.isValid != false else { return false }
                try await initialize(client, vault: cache, userID: response.profile.id, password: password)
                #if os(macOS)
                request?.markAuthenticated()
                #endif
            } else {
                let read = readUnlockKey, context = VaultAuthenticationContext(value: request?.context)
                let evaluation: @Sendable (Bool) -> Void = { [weak request] active in
                    // Serial main-queue delivery preserves evaluation start/end order.
                    DispatchQueue.main.async { request?.setEvaluating(active) }
                }
                let key = try await Task.detached {
                    let key = try read(context.value, reason, evaluation)
                    #if os(macOS)
                    if key != nil { request?.markAuthenticated() }
                    #endif
                    return key
                }.value
                guard let key else { throw VaultError.message("Use your master password and enable biometric unlock again.") }
                response = try await responseTask.value
                guard operation == generation, !Task.isCancelled, request?.isValid != false else { return false }
                try await initialize(client, vault: cache, userID: response.profile.id, key: key)
            }
            guard operation == generation, !Task.isCancelled, request?.isValid != false else { return false }
            accountEpoch = try await recovery.withCredentials {
                guard operation == generation, request?.isValid != false else { throw CancellationError() }
                if let state = try revocations.state() { return state.epoch }
                let initial = VaultRevocations.AccountState()
                try revocations.save(initial)
                return initial.epoch
            }
            sessionBinding = try VaultBinding(cache)
            if needsRecovery {
                let api = try authenticatedAPI(for: cache)
                defer { api.close() }
                guard try await refreshToken(for: cache) != nil else {
                    throw VaultError.message("A previous save needs checking. Sign in and sync before using this vault.")
                }
                let tokens = try await refreshSession(api: api, cache: cache)
                guard operation == generation, !Task.isCancelled, request?.isValid != false else { return false }
                accessToken = tokens.access_token
                let raw = try await api.sync(token: tokens.access_token)
                let fresh = try await Self.decodeSync(raw)
                guard operation == generation, !Task.isCancelled, request?.isValid != false else { return false }
                try await validateProfile(fresh.profile, for: cache)
                cache = EncryptedVault(version: cache.version, server: cache.server, email: cache.email,
                    kdf: cache.kdf, encryptedKey: cache.encryptedKey, encryptedPrivateKey: cache.encryptedPrivateKey,
                    sync: raw, syncedAt: .now, epoch: cache.epoch)
                response = fresh
            }
            let result = try await decrypt(client, vault: cache, response: response)
            guard operation == generation, !Task.isCancelled, request?.isValid != false else { return false }
            let pendingKey = try await checkPendingKey(readScope.isLimited ? nil : try? pendingStore.load(migratingFor: cache),
                                                        vault: cache, client: client)
            guard operation == generation, !Task.isCancelled, request?.isValid != false else { return false }
            if needsRecovery {
                try persistCache(cache); self.cache = cache
                try clearWriteMarker()
            }
            if let pendingKey { try pendingStore.rewrap(pendingKey) }
            // Another process may have cleared the marker after its own recovery sync.
            clearReviewFlagsIfReconciled()
            guard !revocations.blocked(cache) else { requireSignIn(); return false }
            #if os(macOS)
            // A disconnected browser will no longer run the release checks.
            // Recheck the durable account and snapshot before publishing instead.
            if request?.continuesWithoutBrowser == true {
                guard try revocations.state()?.epoch == accountEpoch,
                      let disk = try loadCache(), disk.sameContents(as: cache) else {
                    requireSignIn()
                    return false
                }
            }
            #endif
            authorizedItems.removeAll()
            self.client = client; isUnlocked = true
            guard operation == generation else { return false }
            adopt(cache, result)
            await refreshPendingChanges()
            guard operation == generation else { return false }
            scheduleCodeSuggestions()
            succeeded = isUnlocked
            return succeeded
        } catch { if operation == generation, request?.isValid != false { self.error = safeMessage(error) } }
        return false
    }

    /// The SDK session committed, but post-commit async work may still be running.
    /// Consumers may retain this request across their successful view transition.
    public func ownsUnlockedSession(_ request: VaultUnlockRequest) -> Bool {
        isUnlocked && unlockOwner === request
    }

    public func observeLock(for request: VaultUnlockRequest) { approvalRequests[ObjectIdentifier(request)] = request }
    public func stopObservingLock(for request: VaultUnlockRequest) {
        approvalRequests.removeValue(forKey: ObjectIdentifier(request))
        if unlockOwner === request { unlockOwner = nil }
    }

    /// A completed unlock belongs to the desktop lock policy.
    public func cancelUnlock(_ request: VaultUnlockRequest) {
        request.invalidate()
        if unlockOwner === request { revokeUnlock() }
    }

    private func revokeUnlock() {
        guard !isUnlocked else { unlockOwner = nil; return }
        unlockOwner = nil
        // The attempt's own operation stops; a recovery token it fetched is dropped.
        generation = UUID(); accessToken = nil
    }

    /// An unlocked session still needs explicit authorization to sign.
    /// Validate its master password with the SDK without publishing another session.
    public func verifyMasterPassword(_ password: String, request: VaultUnlockRequest) async -> Bool {
        #if VAULT_STUDIO
        return request.isValid && isUnlocked && studioPassword(password)
        #endif
        guard !busy, isUnlocked, request.isValid, let client, let cache else { return false }
        let operation = generation
        do {
            _ = try await client.auth().validatePasswordUserKey(password: password, encryptedUserKey: cache.encryptedKey)
            return operation == generation && isUnlocked && request.isValid && !Task.isCancelled
        } catch { return false }
    }

    public func enableBiometrics() async {
        #if VAULT_STUDIO
        biometricEnabled = true; studioAction("Touch ID enabled for this demo"); return
        #endif
        guard !busy, let client, isUnlocked else { return }
        busy = true; error = nil
        let operation = generation
        defer { busy = false }
        do {
            let key = try await client.crypto().getUserEncryptionKey()
            guard operation == generation, let cache, !revocations.blocked(cache) else { return }
            try await recovery.withCredentials {
                guard operation == generation else { throw CancellationError() }
                guard canReleaseCredentials() else { throw VaultSyncIssue.signInRequired }
                try retryKeychainCleanup()
                try VaultKeychain.save(key, account: "unlockKey", biometric: true)
            }
            preferences?.set(true, forKey: "biometricEnabled")
            biometricEnabled = true
        } catch { self.error = safeMessage(error) }
    }

    public func disableBiometrics() {
        #if VAULT_STUDIO
        biometricEnabled = false; studioAction("Touch ID disabled for this demo"); return
        #endif
        guard !busy else { return }
        do {
            try VaultKeychain.delete("unlockKey")
            preferences?.set(false, forKey: "biometricEnabled")
            biometricEnabled = false
        } catch { self.error = safeMessage(error) }
    }

    public private(set) var isSyncing = false
    public private(set) var syncIssue: VaultSyncIssue? {
        didSet {
            #if os(macOS)
            // A rejected server profile can leave the old encrypted cache
            // intact. It must not leave the old account's grants usable.
            if syncIssue == .accountChanged { accountChanged?(nil) }
            #endif
        }
    }
    public private(set) var lastSyncCheck: Date?
    @ObservationIgnored private var syncOperation: UUID?
    @ObservationIgnored private var syncAPI: VaultAPI?
    @ObservationIgnored private var syncDecrypt: Task<VaultReader.Result?, Error>?
    @ObservationIgnored private var serverRevision: Int64?
    @ObservationIgnored private var lastFullSync: Date?
    @ObservationIgnored private var automaticSyncFailures = 0
    @ObservationIgnored private var syncLoopOperation: UUID?
    @ObservationIgnored private var refreshAfterConflict = false
    @ObservationIgnored private var notificationTask: Task<Void, Never>?
    @ObservationIgnored private var notificationConnection: (any VaultNotificationConnection)?
    @ObservationIgnored private var syncWake: Task<Void, Error>?
    @ObservationIgnored private var notificationPending = false
    @ObservationIgnored private var notificationDue = ContinuousClock.now
    public private(set) var liveSyncConnected = false

    // A read never owns the UI's busy flag. Starting a write or locking preempts it.
    public func hasEditConflict(itemID: String?, revision: String?) -> Bool {
        guard let itemID, let revision else { return false }
        return editRevision(itemID: itemID) != revision
    }

    func editingConflict() -> VaultError {
        refreshAfterConflict = true
        return .message("This entry changed on another device. Your draft has not been saved. Loading the latest version for review.")
    }

    func cancelSync() {
        syncOperation = nil; syncAPI?.close(); syncAPI = nil
        syncDecrypt?.cancel(); syncDecrypt = nil; isSyncing = false
    }

    // Arm synchronously before the Mac owner queues its first poll. All requests
    // share one deadline. Timing out never cancels the sync or exempts its commit.
    @ObservationIgnored private var initialSyncWait: Task<Void, Never>?

    public func prepareInitialSync() {
        guard lastFullSync == nil else { return }
        initialSyncWait?.cancel()
        let deadline = ContinuousClock.now + .milliseconds(1500)
        initialSyncWait = Task { try? await Task.sleep(until: deadline, clock: .continuous) }
    }

    public func awaitInitialSyncIfNeeded() async -> Bool {
        let session = generation
        await initialSyncWait?.value
        return !Task.isCancelled && isUnlocked && generation == session
    }

    private func endInitialSyncWait() {
        initialSyncWait?.cancel()
        initialSyncWait = nil
    }

    /// Scoped to an unlocked app (foreground only on iOS). Extensions retain their
    /// existing request lifecycle and never start a notification listener.
    public func automaticSyncLoop(interval: Duration = .seconds(30)) async {
        notificationTask?.cancel(); notificationConnection?.close(); syncWake?.cancel()
        let loop = UUID(); syncLoopOperation = loop
        notificationPending = false; liveSyncConnected = false
        let listener = Task { await notificationLoop(loop: loop) }
        notificationTask = listener
        defer {
            listener.cancel()
            if syncLoopOperation == loop {
                syncLoopOperation = nil; notificationTask = nil
                notificationConnection?.close(); notificationConnection = nil
                notificationPending = false; liveSyncConnected = false; syncWake?.cancel(); syncWake = nil; cancelSync()
            }
        }
        await withTaskCancellationHandler {
            var nextPoll = ContinuousClock.now
            while !Task.isCancelled && isUnlocked && syncLoopOperation == loop {
                let now = ContinuousClock.now
                if !busy && !isSyncing && (now >= nextPoll || (notificationPending && now >= notificationDue)) {
                    let pushed = notificationPending && now >= notificationDue
                    if pushed { notificationPending = false }
                    let previous = lastFullSync
                    await sync(automatic: true, force: pushed)
                    // A local write or another provider can win during the read.
                    // Keep its invalidation hint until a later read can commit.
                    if pushed && lastFullSync == previous && syncIssue == nil {
                        notificationPending = true; notificationDue = .now + .milliseconds(250)
                    }
                    nextPoll = .now + interval * min(10, 1 << min(automaticSyncFailures, 4))
                }
                guard !Task.isCancelled, isUnlocked, syncLoopOperation == loop else { return }
                let deadline = busy || isSyncing ? ContinuousClock.now + .milliseconds(250)
                    : notificationPending ? min(nextPoll, notificationDue) : nextPoll
                let sleeper = Task { try await Task.sleep(until: deadline, clock: .continuous) }
                syncWake = sleeper
                await withTaskCancellationHandler {
                    _ = try? await sleeper.value
                } onCancel: { sleeper.cancel() }
                if syncLoopOperation == loop { syncWake = nil }
            }
        } onCancel: { listener.cancel() }
    }

    private func notificationLoop(loop: UUID) async {
        var failures = 0
        while !Task.isCancelled && isUnlocked && syncLoopOperation == loop {
            guard let token = accessToken, let snapshot = cache, let binding = sessionBinding,
                  syncIssue != .signInRequired else {
                do { try await Task.sleep(for: .milliseconds(250)) } catch { return }
                continue
            }
            let connection = notificationFactory()
            notificationConnection = connection
            do {
                _ = try await refreshToken(for: snapshot)
                try await connection.run(server: binding.server, token: token) { [weak self] event in
                    guard let self, self.syncLoopOperation == loop, self.sessionBinding == binding,
                          self.isUnlocked, !Task.isCancelled else { return }
                    self.liveSyncConnected = true; failures = 0
                    switch event {
                    case .refresh:
                        // First event sets a fixed deadline; a continuous burst
                        // must not postpone syncing forever.
                        if !self.notificationPending {
                            self.notificationDue = .now + .milliseconds(200)
                            self.syncWake?.cancel()
                        }
                        self.notificationPending = true
                    case .logout:
                        await self.revoke(snapshot, epoch: self.accountEpoch)
                    }
                }
            } catch { /* Polling remains available; do not expose network payloads. */ }
            connection.close()
            guard !Task.isCancelled, isUnlocked, syncLoopOperation == loop else { return }
            notificationConnection = nil; liveSyncConnected = false
            failures = min(failures + 1, 7)
            do { try await Task.sleep(for: .seconds(min(60, 1 << (failures - 1)))) } catch { return }
            // Refresh an expired access token through the existing HTTPS path.
            await sync(automatic: true)
        }
    }

    private func checkAfterSync(_ operation: UUID) throws {
        guard operation == generation, isUnlocked, !Task.isCancelled else { throw CancellationError() }
    }

    private static func sameCache(_ a: EncryptedVault?, _ b: EncryptedVault?) -> Bool {
        a == b
    }

    public enum SyncOutcome: Equatable, Sendable {
        case adopted, unchanged, interrupted, failed
    }

    @discardableResult
    public func sync(automatic: Bool = false, force: Bool = false) async -> SyncOutcome {
        #if VAULT_STUDIO
        syncIssue = nil; lastSyncCheck = .now; pendingItems = []; studioAction("Demo sync completed"); return .adopted
        #endif
        guard !busy, !isSyncing, isUnlocked, let client, let cache else { return .interrupted }
        let id = UUID(), operation = generation, access = accessRevision
        syncOperation = id; isSyncing = true
        if !automatic { syncIssue = nil }
        defer {
            if syncOperation == id { cancelSync() }
            if automatic, generation == operation { endInitialSyncWait() }
        }
        func check() throws {
            guard operation == generation, syncOperation == id, isUnlocked, !busy, !Task.isCancelled,
                  access == accessRevision, Self.sameCache(self.cache, cache) else { throw CancellationError() }
        }
        var receivedSnapshot = false
        do {
            guard !recovery.required else {
                lock(); error = "A previous save needs checking. Unlock online to refresh the vault."; return .failed
            }
            // Compare encrypted snapshots under the write lease at commit. This
            // lets provider writes run while the network request is in flight.
            let diskSnapshot = try loadCache()
            let api = try authenticatedAPI(for: cache)
            syncAPI = api
            defer { api.close() }
            var token = accessToken
            func refresh() async throws {
                guard try await refreshToken(for: cache) != nil else { throw VaultSyncIssue.signInRequired }
                let tokens: TokenResponse
                do { tokens = try await refreshSession(api: api, cache: cache) }
                catch let failure as VaultHTTPError where [400, 401, 403].contains(failure.status) { throw VaultSyncIssue.signInRequired }
                try check()
                token = tokens.access_token; accessToken = token
            }
            func request(_ read: (String) async throws -> Data) async throws -> Data {
                if token == nil { try await refresh() }
                do { return try await read(token!) }
                catch let failure as VaultHTTPError where failure.status == 401 {
                    try await refresh()
                    return try await read(token!)
                }
            }
            var revision: Int64?
            if automatic {
                do {
                    let data = try await request { try await api.accountRevision(token: $0) }
                    revision = try JSONDecoder().decode(Int64.self, from: data)
                    guard revision! >= 0 else { throw VaultSyncIssue.failed }
                } catch let failure as VaultHTTPError where [404, 405].contains(failure.status) {
                    // Older servers fall back to a full sync.
                    revision = nil
                }
                try check()
                if !force, !hasPublishablePendingChanges, let revision, revision == serverRevision,
                   let lastFullSync, Date().timeIntervalSince(lastFullSync) < 300 {
                    lastSyncCheck = .now; syncIssue = nil; automaticSyncFailures = 0
                    return .unchanged
                }
            }
            let raw = try await request { try await api.sync(token: $0) }
            try check()
            receivedSnapshot = true
            let response = try await Self.decodeSync(raw)
            try check()
            try await validateProfile(response.profile, for: cache)
            let updated = EncryptedVault(version: cache.version, server: cache.server, email: cache.email, kdf: cache.kdf,
                encryptedKey: cache.encryptedKey, encryptedPrivateKey: cache.encryptedPrivateKey, sync: raw, syncedAt: .now, epoch: cache.epoch)
            let scope = readScope, canReuse = adoptedRevision == access
            let task = Task.detached(priority: .utility) { () throws -> VaultReader.Result? in
                // Reuse the active decrypted state only for the same encrypted
                // input. A divergent durable base requires a fresh review too.
                if canReuse, diskSnapshot?.sameContents(as: cache) == true, updated.equivalentForSync(to: cache) {
                    return nil
                }
                return try await VaultReader.read(client: client, response: response, scope: scope, vault: updated)
            }
            syncDecrypt = task
            let result = try await task.value
            try check()
            let committed: EncryptedVault
            do {
                let lease = try recovery.acquire(); defer { lease.release() }
                guard !recovery.required else {
                    lock(); error = "A previous save needs checking. Unlock online to refresh the vault."; return .failed
                }
                let durable = try loadCache()
                try check()
                guard let accountEpoch, !revocations.blocked(cache),
                      (try? revocations.state()?.epoch) == accountEpoch else {
                    requireSignIn()
                    return .failed
                }
                // A competing refresh can have committed this same response.
                // Adopt its timestamp without overwriting a different snapshot.
                if Self.sameCache(durable, diskSnapshot) {
                    // Provider receipts bind the wire bytes. Retain them
                    // across processes when only serialization changed.
                    var refreshed = cache
                    refreshed.syncedAt = updated.syncedAt
                    committed = result == nil ? refreshed : updated
                    try persistCache(committed)
                } else if let durable, durable.sameContents(as: updated) {
                    committed = durable
                } else { throw CancellationError() }
                if let result {
                    adopt(committed, result)
                } else {
                    // Preserve presented objects, SSH keys and observed offers.
                    // Even a timestamp-only write supersedes an idle disk read.
                    storedCache = committed
                    snapshotStamp = snapshotURL.flatMap { try? VaultStorage.SnapshotStamp($0) }
                }
                serverRevision = revision; lastFullSync = .now; lastSyncCheck = .now
                syncIssue = nil; automaticSyncFailures = 0
            }
            // Index updates are also session-scoped and check lock/cancellation.
            scheduleCodeSuggestions()
            try checkAfterSync(operation)
            cancelSync()
            await publishPendingChanges()
            await publishFolderDeletions()
            try checkAfterSync(operation)
            // Entering a publisher clears the polling revision, even if it
            // only identified a conflict and left the confirmed cache intact.
            if syncIssue == nil, self.cache?.sameContents(as: committed) == true { serverRevision = revision }
            return .adopted
        } catch is CancellationError {
            // A foreground action, another process's write, or scene change won.
            return .interrupted
        } catch {
            guard operation == generation, syncOperation == id, !Task.isCancelled else { return .interrupted }
            // A received but unreadable or uncommittable snapshot cannot
            // establish equivalence. A failed network poll supplies no update.
            if receivedSnapshot { invalidateAuthorization() }
            syncIssue = VaultSyncIssue.classify(error)
            automaticSyncFailures = min(automaticSyncFailures + 1, 4)
            return .failed
        }
    }

    private var writer: VaultWriteCoordinator? {
        guard !busy, isUnlocked, let client, let cache else { return nil }
        return VaultWriteCoordinator(session: self, client: client, cache: cache, recovery: recovery)
    }

    public func setTrashed(itemID: String, trashed: Bool) async -> Bool {
        #if VAULT_STUDIO
        if trashed, var item = items.first(where: { $0.id == itemID }) {
            item.deletedAt = .now; trash.append(item); items.removeAll { $0.id == itemID }
        } else if !trashed, var item = trash.first(where: { $0.id == itemID }) {
            item.deletedAt = nil; items.append(item); trash.removeAll { $0.id == itemID }
        } else { return false }
        studioAction(trashed ? "Demo entry moved to Trash" : "Demo entry restored"); return true
        #endif
        guard let writer, let item = (trashed ? items : trash).first(where: { $0.id == itemID }),
              trashed ? (item.canTrash && canReveal(item)) : item.canRestore else { return false }
        return await writer.trash(item, trashed: trashed)
    }

    public func saveCode(_ setup: OTPSetup, confirmation: OTPSetupConfirmation) async -> Bool {
        guard confirmation.reviewed.sessionGeneration == unlockedSessionID else { return false }
        let itemID = confirmation.reviewed.itemID
        guard let item = items.first(where: { $0.id == itemID }), OTPUpdate.eligible(item) else { return false }
        do {
            try confirmation.validate(name: item.name, username: item.username, seed: item.totp, revision: item.cipherRevision)
        } catch { self.error = safeMessage(error); return false }
        #if VAULT_STUDIO
        guard let index = items.firstIndex(where: { $0.id == itemID && OTPUpdate.eligible($0) }) else { return false }
        items[index].totp = setup.uri; studioAction("Saved demo authenticator"); return true
        #endif
        guard let writer else { return false }
        return await writer.edit(id: itemID, revision: confirmation.revisionDate, offline: false, kind: .code) {
            guard canReveal(item), OTPUpdate.eligible(item) else { throw CancellationError() }
        } prepare: { raw, client in
            guard let raw else { throw CancellationError() }
            let original = try JSONDecoder().decode(EncryptedCipher.self, from: raw)
            let current = try await client.vault().ciphers().decrypt(cipher: original.sdkValue())
            try confirmation.validate(name: current.name, username: current.login?.username,
                                      seed: current.login?.totp, revision: original.revisionDate)
            return try await OTPUpdate.payload(raw: raw, seed: setup.uri, client: client)
        } != nil
    }

    public func editRevision(itemID: String) -> String? {
        #if VAULT_STUDIO
        return items.contains { $0.id == itemID } ? "studio-revision" : nil
        #endif
        guard let item = items.first(where: { $0.id == itemID }), canReveal(item) else { return nil }
        return try? cache?.response().ciphers.first(where: { $0.id == itemID })?.revisionDate
    }

    public func loadSSHKeyMaterial() async throws -> [VaultSSHKeyMaterial] {
        guard canReleaseMainAppSecrets(), let client, let cache else { throw CancellationError() }
        let operation = generation
        let result = try await decrypt(client, vault: cache)
        guard operation == generation, isUnlocked, !Task.isCancelled, canReleaseMainAppSecrets() else { throw CancellationError() }
        return result.sshKeys
    }

    public func sshPrivateKeySource(itemID: String) -> SSHPrivateKeySource? {
        guard case .fullVault = readScope, canReleaseMainAppSecrets(),
              let item = displayItems.first(where: { $0.id == itemID }),
              item.type == .sshKey, item.deletedAt == nil, item.canViewSecrets, canReveal(item) else { return nil }
        var revision = ""
        if let current = items.first(where: { $0.id == itemID }) {
            guard current.type == .sshKey, current.deletedAt == nil, current.canViewSecrets, canReveal(current) else { return nil }
            guard let response = try? cache?.response() else { return nil }
            let matches = response.ciphers.filter { $0.id == itemID }
            guard matches.count == 1, let cipher = matches.first,
                  cipher.type == 5, cipher.deletedDate == nil, cipher.archivedDate == nil,
                  cipher.viewPassword != false,
                  cipher.organizationId == nil || OrganizationEditing.canView(cipher, response: response),
                  (cipher.reprompt ?? 0) == 0 || items.contains(where: { $0.id == itemID && hasGrant($0) }) else { return nil }
            revision = cipher.revisionDate
        }
        if let pending = pendingChange(for: itemID) {
            guard pending.state == .queued, canReviewPending(pending) else { return nil }
            // A missing confirmed entry must never be replaced by an old local draft.
            guard pending.existingID == nil || items.contains(where: { $0.id == itemID }) else { return nil }
            return SSHPrivateKeySource(revision: revision,
                                       pendingID: pending.id, editVersion: pending.editVersion,
                                       publicKey: item.sshPublicKey, fingerprint: item.sshFingerprint)
        }
        guard !revision.isEmpty else { return nil }
        return SSHPrivateKeySource(revision: revision, publicKey: item.sshPublicKey, fingerprint: item.sshFingerprint)
    }

    /// Decrypt only the displayed SSH entry on demand. Never put the PEM on VaultItem
    /// or retain it on the session. Recheck the source and reveal grant after SDK work.
    public func sshPrivateKey(itemID: String, source: SSHPrivateKeySource) async throws -> String {
        guard let client, let cache, sshPrivateKeySource(itemID: itemID) == source else { throw CancellationError() }
        let operation = generation
        let response = try cache.response()
        func checkedCipher() throws -> EncryptedCipher {
            guard sshPrivateKeySource(itemID: itemID) == source else { throw CancellationError() }
            let confirmed = response.ciphers.filter { $0.id == itemID }
            func validate(_ cipher: EncryptedCipher) throws {
                guard cipher.type == 5, cipher.deletedDate == nil, cipher.archivedDate == nil,
                      cipher.viewPassword != false,
                      cipher.organizationId == nil || OrganizationEditing.canView(cipher, response: response),
                      (cipher.reprompt ?? 0) == 0 || items.contains(where: { $0.id == itemID && hasGrant($0) }) else { throw CancellationError() }
            }
            if source.pendingID == nil || pendingChange(for: itemID)?.existingID != nil {
                guard confirmed.count == 1, confirmed[0].revisionDate == source.revision else { throw CancellationError() }
                let root = try JSONSerialization.jsonObject(with: cache.sync) as? [String: Any]
                let object = (root?["ciphers"] as? [[String: Any]])?.first { $0["id"] as? String == itemID }
                guard let object, (try? EntryProperties.requireFullPayload(object)) != nil else { throw CancellationError() }
                try validate(confirmed[0])
            }
            if let pendingID = source.pendingID {
                guard let queue = try pendingStore.load() else { throw CancellationError() }
                try queue.validate(vault: cache)
                guard let change = queue.changes.first(where: { $0.id == pendingID }),
                      change.editVersion == source.editVersion, change.state == .queued,
                      change.itemID == pendingChange(for: itemID)?.existingID,
                      change.itemID == nil || change.revision == source.revision else { throw CancellationError() }
                let cipher = try VaultPendingChanges.validatePayload(change.payload)
                guard cipher.id == itemID else { throw CancellationError() }
                try validate(cipher)
                return cipher
            }
            return confirmed[0]
        }
        let cipher = try checkedCipher()
        let sdk = try await EntryDuplicate.client(for: cipher, vault: cache, unlocked: client)
        let view = try await sdk.vault().ciphers().decrypt(cipher: cipher.sdkValue())
        guard operation == generation, isUnlocked, !Task.isCancelled,
              self.cache?.sync == cache.sync, sshPrivateKeySource(itemID: itemID) == source,
              let key = view.sshKey, !key.privateKey.isEmpty,
              let displayed = displayItems.first(where: { $0.id == itemID }),
              key.publicKey == displayed.sshPublicKey, key.fingerprint == displayed.sshFingerprint else { throw CancellationError() }
        // Also detect a queued edit made by another process during decryption.
        let latest = try checkedCipher()
        guard latest.sshKey?.privateKey == cipher.sshKey?.privateKey,
              latest.key == cipher.key else { throw CancellationError() }
        return key.privateKey
    }

    public func generatePassword(length: Int, symbols: Bool) throws -> String {
        #if VAULT_STUDIO
        return try makeClient().generators().password(settings: PasswordGeneratorRequest(
            lowercase: true, uppercase: true, numbers: true, special: symbols, length: UInt8(clamping: length),
            avoidAmbiguous: true, minLowercase: 1, minUppercase: 1, minNumber: 1,
            minSpecial: symbols ? 1 : nil, customRequiredChars: nil, customAllowedChars: nil, maxConsecutive: nil))
        #endif
        guard isUnlocked, let client, (12...64).contains(length) else {
            throw VaultError.message("Unlock the vault to generate a password.")
        }
        return try client.generators().password(settings: PasswordGeneratorRequest(
            lowercase: true, uppercase: true, numbers: true, special: symbols, length: UInt8(length),
            avoidAmbiguous: true, minLowercase: 1, minUppercase: 1, minNumber: 1,
            minSpecial: symbols ? 1 : nil, customRequiredChars: nil, customAllowedChars: nil, maxConsecutive: nil))
    }

    /// A successful server write is never presented as a retryable local failure.
    public func saveLogin(_ draft: LoginDraft, itemID: String?, revision: String?, shared: SharedDestination? = nil) async -> Bool {
        #if VAULT_STUDIO
        guard !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
        var item = VaultItem(id: itemID ?? UUID().uuidString, name: draft.name, username: draft.username,
            password: draft.password, notes: draft.notes,
            uris: draft.addresses.map { LoginUriView(uri: $0, match: nil, uriChecksum: nil) },
            requiresMasterPassword: false, isLogin: true)
        item.totp = draft.totp.isEmpty ? nil : draft.totp
        studioStore(item, properties: draft.properties); return true
        #endif
        if shared != nil || items.contains(where: { $0.id == itemID && $0.organizationID != nil }) {
            return await saveShared(.login(draft), itemID: itemID, revision: revision, destination: shared) != nil
        }
        guard let writer else { return false }
        return await writer.edit(id: itemID, revision: revision, folder: draft.properties?.folderID) {
            guard let itemID else { return }
            guard let item = items.first(where: { $0.id == itemID }), revision != nil, hasItemAccess(item),
                  !item.requiresMasterPassword || canReveal(item) else { throw CancellationError() }
        } prepare: { raw, client in
            try await LoginDraft.payload(raw: raw, draft: draft, client: client)
        } != nil
    }

    /// Personal note/card/identity writes preserve opaque ciphertext and block
    /// retries until a sync resolves any uncertain server operation.
    public func saveRecord(_ draft: RecordDraft, itemID: String?, revision: String?, shared: SharedDestination? = nil) async -> String? {
        #if VAULT_STUDIO
        guard !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
        var item = VaultItem(id: itemID ?? UUID().uuidString, name: draft.name, username: nil, password: nil,
            notes: draft.notes, uris: [], requiresMasterPassword: false)
        item.type = draft.kind.cipherType; item.card = draft.card; item.identity = draft.identity; item.database = draft.database
        studioStore(item, properties: draft.properties); return item.id
        #endif
        if shared != nil || items.contains(where: { $0.id == itemID && $0.organizationID != nil }) {
            return await saveShared(.note(draft), itemID: itemID, revision: revision, destination: shared)
        }
        guard let writer else { return nil }
        return await writer.edit(id: itemID, revision: revision, folder: draft.properties?.folderID, offline: draft.database == nil) {
            guard let itemID else { return }
            guard let item = items.first(where: { $0.id == itemID }),
                  draft.database == nil ? item.canEditRecord : item.canEditDatabase,
                  item.type == draft.kind.cipherType, canReveal(item), revision != nil else { throw CancellationError() }
        } prepare: { raw, client in
            try await RecordDraft.payload(raw: raw, draft: draft, client: client)
        }
    }

    func verifyFolder(_ id: String, api: VaultAPI, token: String, client: Client) async throws {
        guard UUID(uuidString: id) != nil else { throw VaultError.message("Choose a valid folder.") }
        let folder = try JSONDecoder().decode(EncryptedFolder.self, from: await api.folder(id: id, token: token))
        guard folder.id == id else { throw VaultError.message("The selected folder is unavailable. Sync and choose it again.") }
        _ = try folder.decrypt(client: client)
    }

    /// Capture exactly what the user will approve; no mutation during preview.
    public func previewTags(_ operation: VaultTagOperation) throws -> VaultTagPreview {
        guard isUnlocked, !busy else { throw VaultError.message("Unlock Vault and wait for the current change.") }
        let visible = displayItems.filter { hasItemAccess($0) && $0.canViewSecrets }
        let names = Set(visible.flatMap(\.tags).map(VaultTags.key))
        switch operation {
        case let .rename(source, target):
            let target = try VaultTags.normalize([target])[0]
            if VaultTags.key(source) != VaultTags.key(target), names.contains(VaultTags.key(target)) {
                throw VaultError.message("That tag already exists. Use Merge tags to combine them.")
            }
        case let .merge(source, target):
            guard VaultTags.key(source) != VaultTags.key(target), names.contains(VaultTags.key(target)) else {
                throw VaultError.message("Choose a different existing tag to merge into.")
            }
        case .assign(let tag, _): _ = try VaultTags.normalize([tag])
        case .remove: break
        }
        let entries = visible.filter(operation.matches).sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }.map { item in
            let before = EntryProperties(item: item)
            var after = before
            let pending = pendingChange(for: item.id)
            var issue: String?
            if !item.canEditProperties { issue = "Read-only entry" }
            else if item.organizationID != nil && syncIssue == .offline { issue = "Shared entries need an online connection" }
            else if !canEditDisplayedItem(item) { issue = "Resolve the pending change first" }
            else if before.tagIssue != nil { issue = before.tagIssue }
            else {
                do {
                    let tags = try operation.tags(from: before.tags)
                    if tags != before.tags { try after.setTags(tags) }
                }
                catch { issue = error.localizedDescription }
            }
            return VaultTagPreview.Entry(item: item, before: before, after: after,
                revision: editRevision(itemID: item.id), pendingID: pending?.id,
                editVersion: pending?.editVersion, issue: issue)
        }
        return VaultTagPreview(session: generation, operation: operation, entries: entries)
    }

    /// Each entry uses the ordinary checked write/queue path. Stop at the first
    /// failure and retain completed changes; never silently restart a partial batch.
    public func applyTags(_ preview: VaultTagPreview) async -> VaultTagResult {
        let entries = preview.changed
        func result(_ count: Int, _ issue: String? = nil) -> VaultTagResult {
            VaultTagResult(completed: count, total: entries.count, issue: issue)
        }
        func current(_ entry: VaultTagPreview.Entry) -> Bool {
            guard isUnlocked, generation == preview.session, !Task.isCancelled,
                  let item = displayItems.first(where: { $0.id == entry.id }),
                  item.canEditProperties, canEditDisplayedItem(item),
                  item.favorite == entry.before.favorite, item.folderID == entry.before.folderID,
                  EntryProperties.fieldsEqual(EntryProperties(item: item).fields.map(\.sdkValue), entry.before.fields.map(\.sdkValue)),
                  editRevision(itemID: item.id) == entry.revision else { return false }
            let pending = pendingChange(for: entry.id)
            return pending?.id == entry.pendingID && pending?.editVersion == entry.editVersion
        }
        let stale = "An entry changed since the preview. Review the remaining entries again."
        guard !busy, entries.allSatisfy(current) else { return result(0, stale) }
        var completed = 0
        for entry in entries {
            guard !busy, current(entry) else { return result(completed, stale) }
            let saved: Bool
            if let pending = pendingChange(for: entry.id) {
                saved = await savePendingProperties(entry.after, pending: pending)
            } else {
                saved = await saveProperties(entry.after, itemID: entry.id, revision: entry.revision) != nil
            }
            guard saved else { return result(completed, error ?? "The change could not be saved. Sync and review the remaining entries.") }
            completed += 1
        }
        return result(completed)
    }

    public func saveProperties(_ draft: EntryProperties, itemID: String, revision: String?) async -> String? {
        #if VAULT_STUDIO
        guard let item = items.first(where: { $0.id == itemID }) else { return nil }
        studioStore(item, properties: draft); return itemID
        #endif
        if items.contains(where: { $0.id == itemID && $0.organizationID != nil }) {
            return await saveShared(.properties(draft), itemID: itemID, revision: revision, destination: nil)
        }
        guard let writer else { return nil }
        return await writer.edit(id: itemID, revision: revision, folder: draft.folderID) {
            guard let item = items.first(where: { $0.id == itemID }), item.canEditProperties,
                  canReveal(item), revision != nil else { throw CancellationError() }
        } prepare: { raw, client in
            guard let raw else { throw CancellationError() }
            return try await EntryProperties.payload(raw: raw, draft: draft, client: client)
        }
    }

    public func saveFolder(name: String, folder: VaultFolder?) async -> String? {
        #if VAULT_STUDIO
        let id = folder?.id ?? UUID().uuidString
        guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
        folders.removeAll { $0.id == id }; folders.append(VaultFolder(id: id, name: name, encryptedName: ""))
        studioAction("Saved folder in this demo"); return id
        #endif
        guard !busy, isUnlocked, let client, let cache else { return nil }
        guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, name.utf8.count <= 1024 else {
            error = "Enter a folder name up to 1,024 bytes."; return nil
        }
        busy = true; error = nil
        let operation = generation
        var progress = VaultWriteCoordinator.WriteProgress.notSubmitted
        defer { busy = false }
        func check() throws { guard generation == operation, isUnlocked, !Task.isCancelled else { throw CancellationError() } }
        do {
            let lease = try recovery.acquire(); defer { lease.release() }
            guard !recovery.required else { throw VaultError.message("Sync and check the previous change before saving.") }
            let api = try authenticatedAPI(for: cache); defer { api.close() }
            if try await refreshToken(for: cache) != nil {
                let tokens = try await refreshSession(api: api, cache: cache); try check()
                accessToken = tokens.access_token
            }
            guard let token = accessToken else { throw VaultError.message("Sign in again before saving.") }
            if let folder {
                let current = try JSONDecoder().decode(EncryptedFolder.self, from: await api.folder(id: folder.id, token: token))
                try check()
                guard current.id == folder.id, current.name == folder.encryptedName else {
                    throw VaultError.message("This folder changed on the server. Cancel, sync and try again.")
                }
            }
            let encrypted = try client.vault().folders().encrypt(folder: FolderView(id: folder?.id, name: name, revisionDate: .now))
            try check(); try beginServerWrite(); progress = .submittedUnverified
            let response = try await api.saveFolder(id: folder?.id, encryptedName: encrypted.name, token: token)
            try check()
            let saved = try JSONDecoder().decode(EncryptedFolder.self, from: response)
            try Self.validateSavedID(saved.id, updating: folder?.id, existing: (try cache.response().folders ?? []).map(\.id))
            guard saved.name == encrypted.name, try saved.decrypt(client: client).name == name else { throw VaultError.message("The saved folder could not be verified.") }
            let object = try JSONSerialization.jsonObject(with: response) as? [String: Any] ?? [:]
            let updated = try confirmedCache(base: cache) { root in
                var objects = root["folders"] as? [[String: Any]] ?? []
                objects.removeAll { $0["id"] as? String == saved.id }
                objects.append(object)
                root["folders"] = objects
            }
            let result = try await decrypt(client, vault: updated); try check()
            progress = .verifiedCachePending
            try persistCache(updated); try clearWriteMarker(); adopt(updated, result)
            return saved.id
        } catch {
            if generation == operation {
                if progress != .notSubmitted {
                    lock()
                    self.error = progress.message(fallback: safeMessage(error))
                } else if !(error is CancellationError) { self.error = safeMessage(error) }
            }
            return nil
        }
    }

    public func prepareSSHKey(algorithm: KeyAlgorithm? = nil, imported: String? = nil, password: String? = nil) async throws -> SshKeyView {
        #if VAULT_STUDIO
        let studioSDK = makeClient()
        if let imported { return try SSHKeyDraft.imported(imported, password: password, client: studioSDK) }
        return try studioSDK.ssh().generateSshKey(keyAlgorithm: algorithm ?? .ed25519)
        #endif
        guard !busy, isUnlocked, let client else { throw VaultError.message("Unlock Vault first.") }
        let operation = generation
        let key = try await Task.detached(priority: .userInitiated) {
            if let imported { return try SSHKeyDraft.imported(imported, password: password, client: client) }
            return try client.ssh().generateSshKey(keyAlgorithm: algorithm ?? .ed25519)
        }.value
        guard operation == generation, isUnlocked, !Task.isCancelled else { throw CancellationError() }
        return key
    }

    /// Compare confirmed entries even when a pending edit masks one in
    /// displayItems. During sync, earlier successful writes are already in items.
    private func checkSSHFingerprint(_ fingerprint: String?, excluding itemID: String?,
                                     editing pendingID: UUID? = nil, includeDrafts: Bool = true) throws {
        guard let fingerprint else { return }
        // Duplicates may already exist on the server. Only a new key can introduce another.
        if let itemID, items.first(where: { $0.id == itemID })?.sshFingerprint == fingerprint { return }
        let existing = items.first { $0.id != itemID && $0.sshFingerprint == fingerprint }
        let other = includeDrafts ? pendingItems.first { $0.id != pendingID && $0.item.sshFingerprint == fingerprint }?.item : nil
        if let duplicate = existing ?? other {
            throw VaultError.message("This key is already saved as \(duplicate.name). Open that entry instead.")
        }
    }

    public func saveSSHKey(_ draft: SSHKeyDraft, itemID: String?, revision: String?) async -> Bool {
        #if VAULT_STUDIO
        guard !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
        var item = VaultItem(id: itemID ?? UUID().uuidString, name: draft.name, username: nil, password: nil,
            notes: draft.notes, uris: [], requiresMasterPassword: false)
        guard let key = draft.replacement ?? studioSSHKey() else { return false }
        item.type = .sshKey; item.sshPublicKey = key.publicKey; item.sshFingerprint = key.fingerprint
        studioStore(item, properties: draft.properties); return true
        #endif
        guard let writer else { return false }
        guard !needsReview(\.sshSaveNeedsReview) else {
            error = "A previous SSH key save needs checking. Unlock online to sync and check your SSH keys before saving again."
            return false
        }
        return await writer.edit(id: itemID, revision: revision, folder: draft.properties?.folderID, kind: .ssh) {
            if let itemID {
                guard let item = items.first(where: { $0.id == itemID }), item.canEditSSH,
                      canReveal(item), revision != nil else { throw CancellationError() }
            }
            try checkSSHFingerprint(draft.replacement?.fingerprint, excluding: itemID)
        } prepare: { raw, client in
            try await SSHKeyDraft.payload(raw: raw, draft: draft, client: client)
        } != nil
    }

    #if DEBUG && !os(macOS)
    /// Public layout fixture only; it cannot change an account-backed SDK session.
    public func preparePasswordSaveRecoveryDemo() {
        guard ProcessInfo.processInfo.environment["VAULT_UI_DEMO"] == "1", client == nil,
              cache?.encryptedKey.isEmpty == true else { return }
        passwordSaveNeedsReview = true
        lock()
        error = "Save could not be confirmed. The password may already be saved. Unlock online to refresh and check this login before trying again."
    }
    #endif

    public func recheckPasswordSave(_ request: PasswordSaveRequest) async {
        guard !busy else { return }
        guard isUnlocked, !recovery.required else {
            if isUnlocked { lock() }
            error = "Unlock online to refresh and check the saved password."
            return
        }
        error = nil
        await sync(force: true)
        guard isUnlocked, !isSyncing, error == nil else { return }
        if let syncIssue { error = syncIssue.message; return }
        if items.contains(where: { request.matches($0) && ExactPassword.equal($0.password, request.password) }) {
            passwordSaveNeedsReview = false
        } else {
            error = "No confirmed save found. Check the existing logins below before starting another save request."
        }
    }

    public func savePassword(_ request: PasswordSaveRequest, choice: PasswordSaveChoice, explicitSelection: Bool = false) async -> Bool {
        guard let writer else { return false }
        guard !needsReview(\.passwordSaveNeedsReview) else {
            error = "Save could not be confirmed. The password may already be saved. Unlock online to refresh and check this login before trying again."
            return false
        }
        return await writer.password(request, choice: choice, explicitSelection: explicitSelection)
    }

    /// Never return an attestation before the encrypted credential is confirmed
    /// on the server and committed to the shared encrypted cache.
    public func registerPasskey(_ request: PasskeyRegistrationRequest, choice: PasskeySaveChoice? = nil) async -> MakeCredentialResult? {
        await registerPreparedPasskey(request, choice: choice)?.result
    }

    // The browser supplies a preparation closure using the SDK web client. All
    // server writes and encrypted-cache verification follow this same path.
    public func registerPreparedPasskey(_ request: PasskeyRegistrationRequest, choice: PasskeySaveChoice? = nil,
        willSubmit: @MainActor () throws -> Void = {},
        prepare: (@Sendable (Client, [VaultPasskey], PasskeySaveTarget?, @escaping @Sendable () async -> Bool) async throws -> PreparedPasskey)? = nil
    ) async -> PreparedPasskey? {
        guard !busy, isUnlocked, let client, let cache else { return nil }
        guard !needsReview(\.registrationNeedsReview) else {
            error = "A previous passkey registration needs checking. Unlock online to refresh this account before creating another passkey."
            return nil
        }
        busy = true; error = nil
        let operation = generation
        defer { busy = false }
        var submitted = false
        defer { lockAfterUnconfirmedWrite(operation, submitted: submitted) }
        do {
            let lease = try recovery.acquire()
            defer { lease.release() }
            guard canReleaseCredentials() else { return nil }
            try request.validate(requireHash: prepare == nil)
            let api = try authenticatedAPI(for: cache)
            defer { api.close() }
            if try await refreshToken(for: cache) != nil {
                let tokens = try await refreshSession(api: api, cache: cache)
                guard operation == generation else { return nil }
                accessToken = tokens.access_token
            }
            guard let token = accessToken else { throw VaultError.message("Sign in again before creating a passkey.") }
            let raw = try await api.sync(token: token)
            let response = try await Self.decodeSync(raw)
            guard operation == generation else { throw CancellationError() }
            try await validateProfile(response.profile, for: cache)
            let fresh = EncryptedVault(version: cache.version, server: cache.server, email: cache.email,
                kdf: cache.kdf, encryptedKey: cache.encryptedKey, encryptedPrivateKey: cache.encryptedPrivateKey,
                sync: raw, syncedAt: Date(), epoch: cache.epoch)
            guard operation == generation else { return nil }
            let existing = try await Passkeys.read(client: client, cache: fresh,
                request: PasskeyRequest(rpID: request.rpID, clientDataHash: request.clientDataHash, allowedIDs: []),
                registrationCheck: true, requireHash: prepare == nil)
            let target: PasskeySaveTarget?
            var targetRevision: String?
            if let choice {
                let id = choice.itemID
                let serverDigest = await Task.detached { VaultReader.reviewDigests(raw)[id] }.value
                guard operation == generation, choice.reviewed.sessionGeneration == generation,
                      let digest = reviewDigests[id], digest == serverDigest,
                      let item = items.first(where: { $0.id == id }), canReveal(item), !item.requiresMasterPassword,
                      choice.reviewToken.map({ itemRevisions[id] == $0 }) ?? choice.reviewed.matches(item, in: generation),
                      let root = try JSONSerialization.jsonObject(with: raw) as? [String: Any],
                      let objects = root["ciphers"] as? [[String: Any]],
                      let object = objects.first(where: { $0["id"] as? String == choice.itemID }) else {
                    throw VaultError.message("This login is no longer available. Cancel and choose it again.")
                }
                let bytes = try JSONSerialization.data(withJSONObject: object)
                let source = try PasskeyRegistration.validateTarget(bytes)
                guard source.revisionDate == item.cipherRevision else { throw editingConflict() }
                targetRevision = source.revisionDate
                target = PasskeySaveTarget(raw: bytes)
            } else { target = nil }
            let authorized: @Sendable () async -> Bool = { [weak self] in
                await MainActor.run { self?.generation == operation && self?.canReleaseCredentials() == true }
            }
            let prepared: PreparedPasskey
            if let prepare { prepared = try await prepare(client, existing, target, authorized) }
            else { prepared = try await PasskeyRegistration.prepare(client: client, request: request, existing: existing, target: target, authorized: authorized) }
            guard !Task.isCancelled, operation == generation, isUnlocked else { return nil }
            if let choice, let target {
                let latest = try await api.cipher(id: choice.itemID, token: token)
                let checked = try EntryProperties.verify(saved: latest, payload: target.raw,
                    allowingSupportedLegacy: true)
                _ = try PasskeyRegistration.validateTarget(latest)
                guard checked.id == choice.itemID, checked.revisionDate == targetRevision else { throw editingConflict() }
                guard !Task.isCancelled, operation == generation, isUnlocked else { return nil }
            }
            // An interrupted POST or PUT may have succeeded. No retry within this request.
            // The exclusive lease spans preflight through commit. From mark to
            // clear only this transaction may proceed, never a credential release.
            guard canReleaseCredentials() else { return nil }
            try willSubmit()
            try beginServerWrite()
            submitted = true
            registrationNeedsReview = true
            let saved: Data
            if let choice { saved = try await api.updateCipher(id: choice.itemID, payload: prepared.payload, token: token) }
            else { saved = try await api.createCipher(payload: prepared.payload, token: token) }
            guard !Task.isCancelled, operation == generation, isUnlocked else { return nil }
            try await PasskeyRegistration.verify(raw: saved, client: client, request: request,
                                                credentialID: prepared.result.credentialId, expectedPayload: prepared.payload, preservesLogin: choice != nil)
            if let choice {
                let checked = try EntryProperties.verify(saved: saved, payload: prepared.payload)
                guard checked.id == choice.itemID else { throw VaultError.message("The server returned a different login.") }
            }
            var root = try JSONSerialization.jsonObject(with: raw) as? [String: Any] ?? [:]
            let object = try JSONSerialization.jsonObject(with: saved) as? [String: Any] ?? [:]
            var ciphers = root["ciphers"] as? [[String: Any]] ?? []
            guard let id = object["id"] as? String, UUID(uuidString: id) != nil else {
                throw VaultError.message("Unexpected saved passkey.")
            }
            try Self.validateSavedID(id, updating: choice?.itemID, existing: response.ciphers.map(\.id))
            if choice != nil {
                guard ciphers.filter({ $0["id"] as? String == id }).count == 1 else {
                    throw VaultError.message("Unexpected saved passkey.")
                }
                ciphers = ciphers.map { $0["id"] as? String == id ? object : $0 }
            } else {
                ciphers.append(object)
            }
            root["ciphers"] = ciphers
            let updated = EncryptedVault(version: fresh.version, server: fresh.server, email: fresh.email,
                kdf: fresh.kdf, encryptedKey: fresh.encryptedKey, encryptedPrivateKey: fresh.encryptedPrivateKey,
                sync: try JSONSerialization.data(withJSONObject: root), syncedAt: fresh.syncedAt, epoch: fresh.epoch)
            let result = try await decrypt(client, vault: updated)
            guard !Task.isCancelled, operation == generation, isUnlocked else { return nil }
            try persistCache(updated)
            try clearWriteMarker()
            adopt(updated, result)
            registrationNeedsReview = false
            guard canReleaseCredentials() else { return nil }
            return prepared
        } catch {
            if operation == generation {
                self.error = registrationNeedsReview
                    ? "Registration could not finish. The passkey may already be saved. Unlock online to refresh and check this account before trying again."
                    : safeMessage(error)
            }
            return nil
        }
    }

    /// Keep saved passkeys available offline. If this device has no match, refresh
    /// once so a credential created on another device can appear in AutoFill.
    public func loadAutoFillPasskeys(for request: PasskeyRequest) async {
        let operation = generation
        await loadPasskeys(for: request)
        guard operation == generation, isUnlocked, !busy, !Task.isCancelled,
              passkeys.isEmpty else { return }
        await sync()
        guard operation == generation, isUnlocked, !Task.isCancelled else { return }
        await loadPasskeys(for: request)
    }

    public func loadPasskeys(for request: PasskeyRequest) async {
        guard isUnlocked, !busy, let client, let cache else { return }
        let operation = generation
        busy = true; error = nil; passkeys = []
        defer { busy = false }
        do {
            let result = try await Passkeys.read(client: client, cache: cache, request: request)
            guard operation == generation, isUnlocked else { return }
            passkeys = result
        } catch {
            if operation == generation { self.error = "Could not load passkeys. Open Vault and sync, then try again." }
        }
    }

    public func assertPasskey(id: String, request: PasskeyRequest) async -> GetAssertionResult? {
        guard !busy, canReleaseCredentials(), let client,
              let selected = passkeys.first(where: { $0.id == id }) else { return nil }
        let operation = generation, revision = accessRevision
        busy = true; error = nil
        defer { busy = false }
        do {
            return try await Passkeys.assert(client: client, selected: selected, request: request) { [weak self] in
                await MainActor.run {
                    self?.generation == operation && self?.accessRevision == revision &&
                    self?.canReleaseCredentials() == true
                }
            }
        } catch {
            if operation == generation { self.error = "This passkey could not sign in. Sync in Vault or use another sign-in method." }
            return nil
        }
    }

    #if os(macOS)
    /// Import a provider's confirmed encrypted cache before listing credentials.
    /// A native registration can finish before desktop live sync receives its event.
    func refreshProviderCache() async throws {
        guard isUnlocked, !busy, let client, let current = cache else { throw VaultError.message("Unlock Vault first.") }
        guard let latest = try loadCache(), latest.syncedAt >= current.syncedAt else { return }
        guard latest.epoch == current.epoch, latest.server == current.server, latest.email == current.email,
              latest.encryptedKey == current.encryptedKey, latest.encryptedPrivateKey == current.encryptedPrivateKey else {
            lock(); throw VaultError.message("Your account changed. Unlock Vault again.")
        }
        guard latest.sync != current.sync else { return }
        let operation = generation
        busy = true; defer { busy = false }
        let response = try latest.response()
        try await validateProfile(response.profile, for: current)
        let result = try await decrypt(client, vault: latest, response: response)
        guard operation == generation, isUnlocked, !Task.isCancelled else { throw CancellationError() }
        let lease = try recovery.acquire()
        defer { lease.release() }
        // The provider may have replaced the file while the SDK was decrypting.
        // Capture the stamp around the confirming read, under the same lease.
        let stamp = try snapshotURL.map { try VaultStorage.SnapshotStamp($0) }
        guard !recovery.required, let binding = sessionBinding, let epoch = accountEpoch,
              try VaultBinding(latest) == binding, !revocations.blocked(latest),
              try revocations.state()?.epoch == epoch, try loadCache() == latest,
              try snapshotURL.map({ try VaultStorage.SnapshotStamp($0) }) == stamp else {
            throw CancellationError()
        }
        authorizedItems.removeAll()
        adopt(latest, result, verifiedStamp: stamp)
    }
    func nativePasskeyCandidates(_ request: PasskeyRequest) async throws -> [VaultPasskey] {
        try await refreshProviderCache()
        guard isUnlocked, !busy, let client, let cache else { throw VaultError.message("Unlock Vault first.") }
        return try await Passkeys.read(client: client, cache: cache, request: request)
    }
    func assertNativeProviderPasskey(_ selected: VaultPasskey, request: PasskeyRequest,
                                    authorized: @escaping @Sendable () async -> Bool) async throws -> GetAssertionResult {
        guard isUnlocked, !busy, let client else { throw VaultError.message("Unlock Vault first.") }
        let session = try passkeySessionAuthorization()
        busy = true; defer { busy = false }
        return try await Passkeys.assert(client: client, selected: selected, request: request) {
            guard await authorized() else { return false }
            return await session()
        }
    }
    public func browserPasskeys(_ request: BrowserPasskeyRequest) async throws -> (keys: [VaultPasskey], revision: UUID) {
        try await refreshProviderCache()
        guard isUnlocked, !busy, let client, let cache else { throw VaultError.message("Unlock Vault first.") }
        let revision = authorizationGeneration
        let reviewed = itemRevisions
        var keys = try await Passkeys.read(client: client, cache: cache, request: request.selection, requireHash: false)
        guard revision == authorizationGeneration else { throw CancellationError() }
        for index in keys.indices {
            let id = keys[index].info.cipherId
            guard let token = reviewed[id], token == itemRevisions[id] else { throw CancellationError() }
            keys[index].reviewToken = token
        }
        return (keys, revision)
    }
    /// Bind an operation to this session generation. This does not establish UV.
    public func passkeySessionAuthorization() throws -> @Sendable () async -> Bool {
        guard isUnlocked, !busy else { throw VaultError.message("Unlock Vault first.") }
        let operation = generation
        let epoch = accountEpoch
        return { [weak self] in
            await MainActor.run {
                self?.generation == operation && self?.accountEpoch == epoch && self?.canReleaseCredentials() == true
            }
        }
    }
    public func assertBrowserPasskey(_ request: BrowserPasskeyRequest, selected: VaultPasskey, revision: UUID,
                              freshlyVerified: Bool, verified: @escaping @Sendable () async -> Bool) async throws -> String {
        // The panel's copy is only an offer. Re-read storage after document and
        // user verification, and give the SDK only the newly decrypted credential.
        let fresh = try await browserPasskeys(request)
        guard revision == fresh.revision, revision == authorizationGeneration, canReleaseCredentials(), !busy, let client,
              let item = items.first(where: { $0.id == selected.info.cipherId }),
              item.isLogin, item.deletedAt == nil, item.canViewSecrets, !item.requiresMasterPassword,
              let current = fresh.keys.first(where: { $0.id == selected.id }),
              let token = selected.reviewToken, token == current.reviewToken,
              current.info.userHandle == selected.info.userHandle, current.matches(request.selection),
              current.cipher.login?.fido2Credentials == selected.cipher.login?.fido2Credentials
        else { throw CancellationError() }
        let operation = generation
        busy = true; defer { busy = false }
        let authorized: @Sendable () async -> Bool = { [weak self] in
            await MainActor.run {
                self?.generation == operation && self?.authorizationGeneration == revision &&
                    self?.itemRevisions[selected.info.cipherId] == token && self?.canReleaseCredentials() == true
            }
        }
        return try await request.assert(client: client, selected: current, freshlyVerified: freshlyVerified, authorized: {
            guard await verified() else { return false }
            return await authorized()
        })
    }
    #endif

    public func lock() {
        pendingEditors.removeAll()
        #if VAULT_STUDIO
        isUnlocked = false; authorizedItems.removeAll(); studioAction("Demo vault locked"); return
        #endif
        let owner = unlockOwner; unlockOwner = nil
        let approvals = approvalRequests.values; approvalRequests = [:]
        owner?.invalidate()
        for request in approvals { request.invalidate() }
        WebsiteIconCache.shared.clear()
        notificationTask?.cancel(); notificationTask = nil; notificationConnection?.close(); notificationConnection = nil
        syncLoopOperation = nil; syncWake?.cancel(); syncWake = nil; notificationPending = false; liveSyncConnected = false
        endInitialSyncWait()
        refreshAfterConflict = false; cancelSync(); serverRevision = nil; lastFullSync = nil; lastSyncCheck = nil; syncIssue = nil; automaticSyncFailures = 0
        duplicateAPI?.close(); duplicateAPI = nil; duplicateStatus = nil
        // Main-app locks revoke Safari's separate iOS memory session. Provider
        // completion must not revoke another provider's active login flow.
        if ["com.nckrtl.vault", "com.nckrtl.vault.mac"].contains(Bundle.main.bundleIdentifier ?? "") {
            revokeSafariSession?()
        }
        cancelAttachmentTransfer()
        generation = UUID()
        invalidateAuthorization()
        scheduledIndexUpdate?.cancel(); scheduledIndexUpdate = nil
        if indexCleanupMarker == nil { indexTask?.cancel() }
        ownsWriteMarker = false
        snapshotStamp = nil
        authorizedItems.removeAll(); repromptAttempts.removeAll()
        decryptionTask?.cancel()
        decryptionTask = nil
        organizations = []; collections = []; folders = []; unavailableOrganizationCount = 0
        pendingItems = []; pendingFolders = []; pendingIssue = nil; isolatedPending = []; pendingOverBudget = false
        sessionBinding = nil; accountEpoch = nil; client = nil; accessToken = nil; sshKeys = []; items = []; trash = []; passkeys = []; skippedCount = 0; isUnlocked = false; error = nil
        #if os(macOS)
        didLock?()
        #endif
    }

    /// Refuses, and changes nothing, while changes wait on this device. `beforeLock`
    /// runs only once sign-out goes ahead, right before the session locks.
    public func signOut(beforeLock: () -> Void = {}, clearLocalData: (() async throws -> Void)? = nil) async {
        #if VAULT_STUDIO
        beforeLock(); lock(); cache = nil; biometricEnabled = false; twoFactorProviders = []; studioAction("Signed out of the demo vault"); return
        #endif
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let lease = try recovery.acquire()
            defer { lease.release() }
            try pendingStore.clearIfEmpty()
            guard !updatesAutoFillIndex || preferences != nil else {
                throw VaultError.message("Could not record code suggestion cleanup. Try signing out again.")
            }
            try await recovery.withCredentials {
                try retryKeychainCleanup()
                scheduleIndexCleanup()
                try revocations.save(.init())
            }
            VaultRevocationObserver.post()
            beforeLock()
            #if os(macOS)
            accountChanged?(nil)
            #endif
            lock()
            clearAccountMetadata()
            // Keep the account and cleanup obligation if removal fails.
            if updatesAutoFillIndex {
                do { try await indexTask?.value }
                catch { throw VaultError.message("Could not clear Apple's code suggestions. Enable Vault in AutoFill & Passwords settings, then retry sign out.") }
            }
            if let clearLocalData {
                try await clearLocalData()
            } else {
                try credentials.delete("unlockKey")
                try credentials.delete("refreshToken")
                try credentials.deleteCache()
            }
            try clearWriteMarker()
            preferences?.set(false, forKey: "biometricEnabled")
            biometricEnabled = false
            cache = nil; twoFactorProviders = []
        } catch { self.error = safeMessage(error) }
    }

    private func scheduleCodeSuggestions() {
        guard updatesAutoFillIndex else { return }
        let operation = generation
        scheduledIndexUpdate?.cancel()
        scheduledIndexUpdate = Task { [weak self] in
            guard let self, self.generation == operation, !Task.isCancelled else { return }
            await self.updateCodeSuggestions()
        }
    }

    func updateCodeSuggestions() async {
        guard updatesAutoFillIndex, let preferences, isUnlocked else { return }
        let operation = generation
        retryPendingIndexCleanup()
        if let indexTask { _ = await indexTask.result }
        guard operation == generation, isUnlocked, !Task.isCancelled, indexTask == nil,
              preferences.object(forKey: AutoFillIndex.pendingCleanupKey) == nil else { return }
        let publication = Task<Void, Error> { [weak self] in
            guard let self else { return }
            defer {
                // Cleanup may already own the tail and be awaiting this task.
                if indexCleanupMarker == nil { indexTask = nil }
                retryPendingIndexCleanup()
            }
            guard !Task.isCancelled, operation == generation else { return }
            let enabled = await codeSuggestionsEnabled()
            guard !Task.isCancelled, operation == generation,
                  preferences.object(forKey: AutoFillIndex.pendingCleanupKey) == nil,
                  canReleaseCredentials() else { return }
            guard enabled else {
                autoFillIndexStatus = "Enable Vault in AutoFill & Passwords settings, then unlock Vault to refresh code suggestions."
                return
            }
            do {
                let status = try await replaceCodeSuggestions(items)
                if operation == generation { autoFillIndexStatus = status }
            } catch {
                if operation == generation {
                    autoFillIndexStatus = "Code suggestions could not be refreshed. Try again in Settings."
                }
            }
        }
        indexTask = publication
        _ = await publication.result
    }

    public func refreshCodeSuggestions() async {
        #if VAULT_STUDIO
        autoFillIndexStatus = "Demo suggestions refreshed"; studioAction("Refreshed demo code suggestions"); return
        #endif
        guard !busy, isUnlocked else { return }
        busy = true
        defer { busy = false }
        await updateCodeSuggestions()
    }

    private func initialize(_ client: Client, vault: EncryptedVault, userID: String, password: String? = nil, key: String? = nil) async throws {
        guard !vault.encryptedKey.hasPrefix("0.") else {
            throw VaultError.message("This account uses an unauthenticated legacy key. Rotate or upgrade your encryption key in the Bitwarden or Vaultwarden web vault, then sign in again.")
        }
        try await client.platform().loadFlags(flags: ["pm-34500-strict-cipher-decryption": true])
        let kdf = try vault.kdf.sdkValue()
        let method: InitUserCryptoMethod
        if let key { method = .decryptedKey(decryptedUserKey: key) }
        else if let password {
            method = .masterPasswordUnlock(password: password, masterPasswordUnlock:
                MasterPasswordUnlockData(kdf: kdf, masterKeyWrappedUserKey: vault.encryptedKey, salt: vault.email))
        } else { throw VaultError.message("Unlock credentials are missing.") }
        try await client.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
            userId: userID, kdfParams: kdf, email: vault.email,
            accountCryptographicState: .v1(privateKey: vault.encryptedPrivateKey), method: method, upgradeToken: nil))
    }

    /// The only SyncResponse decode in this file: always off the main actor (note 22).
    nonisolated static func decodeSync(_ raw: Data) async throws -> SyncResponse {
        try await Task.detached(priority: .userInitiated) { try JSONDecoder().decode(SyncResponse.self, from: raw) }.value
    }

    func decrypt(_ client: Client, vault: EncryptedVault, response: SyncResponse? = nil) async throws -> VaultReader.Result {
        let scope = readScope
        let task = Task.detached(priority: .userInitiated) {
            try await VaultReader.read(client: client, response: response ?? vault.response(), scope: scope, vault: vault)
        }
        let operation = generation
        decryptionTask = task
        #if os(macOS) && DEBUG
        if isUnlocking { await unlockDecryptionStarted?() }
        #endif
        defer { if operation == generation { decryptionTask = nil } }
        return try await task.value
    }

    /// Every replacement, including a snapshot fetched for a write, resets the
    /// authorization context. Only an unambiguous unchanged grant can survive.
    private func adopt(_ snapshot: EncryptedVault, _ result: VaultReader.Result,
                       verifiedStamp: VaultStorage.SnapshotStamp? = nil) {
        if !authorizedItems.isEmpty {
            let candidates = Dictionary(grouping: result.items.filter { authorizedItems[$0.id] != nil }, by: \.id)
            authorizedItems = authorizedItems.filter { id, grant in
                guard let matches = candidates[id], matches.count == 1, let item = matches.first,
                      item.canViewSecrets, item.requiresMasterPassword else { return false }
                return grant == ItemGrant(item, session: generation)
            }
        }
        repromptAttempts.removeAll()
        snapshotStamp = verifiedStamp ?? snapshotURL.flatMap { try? VaultStorage.SnapshotStamp($0) }
        let oldTokens = itemRevisions
        var tokens: [String: UUID] = [:]
        for item in result.items {
            if let digest = result.reviewDigests[item.id], reviewDigests[item.id] == digest,
               let previous = oldTokens[item.id] {
                tokens[item.id] = previous
            } else { tokens[item.id] = UUID() }
        }
        reviewDigests = result.reviewDigests
        itemRevisions = tokens
        adopting = true
        cache = snapshot
        items = result.items; trash = result.trash; passkeys = []; sshKeys = result.sshKeys.map { VaultSSHKey(id: $0.id, name: $0.name) }; skippedCount = result.skipped
        organizations = result.organizations; collections = result.collections; folders = result.folders
        unavailableOrganizationCount = result.unavailableOrganizations
        adopting = false
        adoptedRevision = accessRevision
        if isUnlocked { sshKeysLoaded?(result.sshKeys) }
    }

    /// Caller holds the write lease. Merge a confirmed server reply into the newest
    /// encrypted cache: the file on disk, when another process saved after this
    /// session loaded it. A cache for another account key is never rebased.
    private func latestCache(_ base: EncryptedVault) throws -> EncryptedVault {
        var source = base
        if let disk = try loadCache(), !Self.sameCache(disk, base) {
            guard disk.epoch == base.epoch, disk.server == base.server, disk.email == base.email, disk.encryptedKey == base.encryptedKey,
                  disk.encryptedPrivateKey == base.encryptedPrivateKey, disk.kdf.kdf == base.kdf.kdf,
                  disk.kdf.kdfIterations == base.kdf.kdfIterations, disk.kdf.kdfMemory == base.kdf.kdfMemory,
                  disk.kdf.kdfParallelism == base.kdf.kdfParallelism else {
                throw VaultError.message("The saved vault changed in another window. Sync and check the entry.")
            }
            source = disk
            // Other entries may have changed: drop per-entry master-password grants.
            authorizedItems.removeAll(); repromptAttempts.removeAll()
        }
        return source
    }

    private func confirmedCache(base: EncryptedVault, merge: (inout [String: Any]) throws -> Void) throws -> EncryptedVault {
        let source = try latestCache(base)
        var root = try JSONSerialization.jsonObject(with: source.sync) as? [String: Any] ?? [:]
        try merge(&root)
        return EncryptedVault(version: source.version, server: source.server, email: source.email,
            kdf: source.kdf, encryptedKey: source.encryptedKey, encryptedPrivateKey: source.encryptedPrivateKey,
            sync: try JSONSerialization.data(withJSONObject: root), syncedAt: source.syncedAt, epoch: source.epoch)
    }

    /// Compare creates with the complete encrypted snapshot, including trash
    /// and entries that could not be displayed. Updates must echo the exact ID.
    static func validateSavedID(_ id: String, updating: String?, existing: [String]) throws {
        guard let uuid = UUID(uuidString: id),
              updating.map({ $0 == id }) ?? !existing.contains(where: { UUID(uuidString: $0) == uuid }) else {
            throw VaultError.message("The server returned an unexpected entry identifier.")
        }
    }

    /// Replace or append one confirmed encrypted cipher.
    private func confirmedCache(base: EncryptedVault, cipher response: Data, updating itemID: String?) throws -> EncryptedVault {
        let object = try JSONSerialization.jsonObject(with: response) as? [String: Any] ?? [:]
        guard let id = object["id"] as? String else { throw VaultError.message("Unexpected saved entry.") }
        return try VaultWriteCoordinator.merge(response, id: id, updating: itemID, into: latestCache(base))
    }

    /// The review flags follow the shared recovery marker. Another process (the
    /// AutoFill extension) may finish the recovery sync and clear it first.
    private func clearReviewFlagsIfReconciled() {
        guard !recovery.required else { return }
        passwordSaveNeedsReview = false; sshSaveNeedsReview = false
        attachmentNeedsReview = false; registrationNeedsReview = false
    }

    private func needsReview(_ flag: KeyPath<VaultSession, Bool>) -> Bool {
        clearReviewFlagsIfReconciled()
        return self[keyPath: flag]
    }

    /// Caller holds the write lease. Keep valid drafts available for fresh
    /// conflict review even when their previous comparison was damaged.
    private func checkPendingKey(_ queue: VaultPendingChanges?, vault: EncryptedVault, client: Client) async throws -> VaultPendingChanges? {
        guard case .fullVault = readScope, let queue,
              (try? queue.validateAccount(vault: vault)) != nil,
              !queue.staleWrappers.isEmpty || queue.account.encryptedKey != vault.encryptedKey || queue.account.userKeyID == nil ||
              queue.changes.contains(where: { $0.reviewedServer != nil }) else { return nil }
        let updated = try await queue.rewrapped(to: vault, client: client)
        guard updated.account.encryptedKey == vault.encryptedKey,
              !updated.staleWrappers.isEmpty || queue.account.encryptedKey != updated.account.encryptedKey ||
              queue.account.userKeyID != updated.account.userKeyID ||
              queue.changes.map(\.editVersion) != updated.changes.map(\.editVersion) else { return nil }
        return updated
    }

    /// An uncertain write must revoke cached secrets before returning to the UI.
    private func lockAfterUnconfirmedWrite(_ operation: UUID, submitted: Bool) {
        guard submitted, operation == generation, recovery.required else { return }
        let message = error ?? "The save could not be confirmed. Unlock online to refresh and check the entry before retrying."
        lock()
        error = message
    }

    // MARK: - Session state used by VaultWriteCoordinator

    func writeToken(api: VaultAPI, cache: EncryptedVault, generation operation: UUID) async throws -> String {
        if try await refreshToken(for: cache) != nil {
            let tokens = try await refreshSession(api: api, cache: cache)
            try checkAfterSync(operation)
            accessToken = tokens.access_token
        }
        guard let accessToken else { throw VaultError.message("Sign in again before saving.") }
        return accessToken
    }

    /// Another process can commit an unrelated edit before we acquire the
    /// lease. Rebase only if the reviewed item and the account keys still match.
    func writeBase(_ base: EncryptedVault, editing id: String?) throws -> EncryptedVault {
        let latest = try latestCache(base)
        if let id, !latest.sameContents(as: base) {
            guard try PendingFolderDeletion.same(base.cipherBytes(id), latest.cipherBytes(id)) else { throw editingConflict() }
        }
        return latest
    }

    func requireWriteBase(_ base: EncryptedVault) throws {
        guard let sessionBinding, let accountEpoch, !revocations.blocked(base),
              let state = try revocations.state(), state.epoch == accountEpoch, state.pendingKeychainCleanup == nil,
              try VaultBinding(base) == sessionBinding else { throw VaultSyncIssue.signInRequired }
        if let disk = try loadCache() {
            guard disk.sameContents(as: base) else { throw VaultError.message("The vault changed in another window. Sync and try again.") }
        } else if requiresDiskCache { throw VaultSyncIssue.signInRequired }
    }

    func persistWrite(_ updated: EncryptedVault, replacing base: EncryptedVault) throws {
        try requireWriteBase(base)
        try persistCache(updated)
    }

    func adoptPasswordRefresh(_ fresh: EncryptedVault, _ result: VaultReader.Result, replacing base: EncryptedVault) throws {
        try persistWrite(fresh, replacing: base)
        adopt(fresh, result)
    }

    func markReview(_ kind: VaultWriteCoordinator.Kind) {
        if kind == .password { passwordSaveNeedsReview = true }
        if kind == .ssh { sshSaveNeedsReview = true }
    }

    func finishWrite(_ updated: EncryptedVault, result: VaultReader.Result, kind: VaultWriteCoordinator.Kind) throws {
        try clearWriteMarker()
        if kind == .trash { revokeSafariSession?() }
        adopt(updated, result)
        if kind == .password { passwordSaveNeedsReview = false }
        if kind == .ssh { sshSaveNeedsReview = false }
    }

    func beginServerWrite() throws {
        guard !recovery.required else {
            throw VaultError.message("A previous save needs checking. Sync and inspect the entry before retrying.")
        }
        try recovery.mark()
        ownsWriteMarker = true
        accessRevision = UUID()
    }

    private func clearWriteMarker() throws {
        try recovery.clear()
        ownsWriteMarker = false
    }

    func safeMessage(_ error: Error) -> String {
        if error is CancellationError { return "The operation was cancelled." }
        if let issue = error as? VaultSyncIssue { return issue.message }
        if let error = error as? VaultCacheLoadError { return error.localizedDescription }
        if let error = error as? VaultError { return error.localizedDescription }
        if let error = error as? PendingFailure { return error.localizedDescription }
        if let error = error as? VaultPendingKeyError { return error.localizedDescription }
        if let error = error as? VaultHTTPError { return error.localizedDescription }
        if let error = error as? URLError {
            return "Cannot reach the vault server (\(error.code.rawValue)). Check your connection and WireGuard."
        }
        // SDK errors can embed sensitive values. Do not render or log them.
        return "The vault operation failed. Check your credentials and try again."
    }

    public func cancelAttachmentTransfer() {
        attachmentOperation = nil
        attachmentPreparation?.cancel(); attachmentPreparation = nil
        attachmentAPI?.close(); attachmentAPI = nil
        attachmentItemID = nil; attachmentStatus = nil; attachmentProgress = nil
    }

    public func uploadAttachment(itemID: String, file: URL) async -> Bool {
        guard !needsReview(\.attachmentNeedsReview) else {
            error = "Sync and check the entry before adding another attachment."
            return false
        }
        return await changeAttachment(itemID: itemID, file: file, removing: nil)
    }

    public func removeAttachment(itemID: String, attachmentID: String) async -> Bool {
        await changeAttachment(itemID: itemID, file: nil, removing: attachmentID)
    }

    private func changeAttachment(itemID: String, file: URL?, removing attachmentID: String?) async -> Bool {
        guard !busy, isUnlocked, let client, let cache,
              let item = items.first(where: { $0.id == itemID }), item.canManageAttachments,
              canReveal(item) else { return false }
        busy = true; error = nil
        let operation = generation
        let transfer = UUID()
        attachmentOperation = transfer; attachmentItemID = itemID
        attachmentStatus = file == nil ? "Removing…" : "Preparing…"
        attachmentProgress = nil
        var submitted = false
        defer { lockAfterUnconfirmedWrite(operation, submitted: submitted) }
        defer {
            attachmentPreparation = nil
            attachmentAPI?.close(); attachmentAPI = nil
            attachmentOperation = nil; attachmentItemID = nil; attachmentStatus = nil; attachmentProgress = nil
            busy = false
        }
        func check() throws {
            try Task.checkCancellation()
            guard operation == generation, attachmentOperation == transfer, hasItemAccess(item) else { throw CancellationError() }
        }
        do {
            let lease = try recovery.acquire()
            defer { lease.release() }
            let api = try authenticatedAPI(for: cache)
            attachmentAPI = api
            if try await refreshToken(for: cache) != nil {
                let tokens = try await refreshSession(api: api, cache: cache)
                try check()
                accessToken = tokens.access_token
            }
            guard let token = accessToken else { throw VaultError.message("Sign in again before changing attachments.") }
            let raw = try await api.cipher(id: itemID, token: token)
            try check()
            let original = try JSONDecoder().decode(EncryptedCipher.self, from: raw)
            try AttachmentUpload.validate(original, itemID: itemID)
            guard let cached = try cache.response().ciphers.first(where: { $0.id == itemID }),
                  original.revisionDate == cached.revisionDate, original.key == cached.key,
                  original.reprompt == cached.reprompt else {
                throw VaultError.message("This entry changed on the server. Sync before changing its attachments.")
            }
            var encrypted: AttachmentEncryptResult?
            let changedID: String
            if let file {
                let cipher = try original.sdkValue()
                attachmentPreparation = Task.detached(priority: .userInitiated) {
                    try AttachmentUpload.encrypt(file: file, cipher: cipher, client: client)
                }
                encrypted = try await attachmentPreparation!.value
                attachmentPreparation = nil
                try check()
                guard let encrypted, let name = encrypted.attachment.fileName, let key = encrypted.attachment.key else {
                    throw VaultError.message("Could not encrypt this attachment.")
                }
                // File-provider downloads/encryption can take time. Check again before reserving.
                let latest = try JSONDecoder().decode(EncryptedCipher.self, from: await api.cipher(id: itemID, token: token))
                try check()
                try AttachmentUpload.validate(latest, itemID: itemID)
                guard latest.key == original.key, latest.revisionDate == original.revisionDate,
                      latest.reprompt == original.reprompt else {
                    throw VaultError.message("This entry changed while preparing the file. Sync and try again.")
                }
                attachmentStatus = "Uploading…"; attachmentProgress = 0
                try beginServerWrite()
                submitted = true
                let reservation = try await api.reserveAttachment(cipherID: itemID, fileName: name,
                    key: key, size: encrypted.contents.count, token: token)
                try check()
                changedID = reservation.attachmentId
                try AttachmentUpload.verify(reservation.cipherResponse, itemID: itemID, attachmentID: changedID, encrypted: encrypted)
                guard reservation.cipherResponse.key == original.key else { throw VaultError.message("The entry's encryption changed. Sync and check its attachments.") }
                try await api.uploadAttachment(cipherID: itemID, attachmentID: changedID, encrypted: encrypted.contents, token: token) { [weak self] progress in
                    Task { @MainActor in
                        guard let self, self.attachmentOperation == transfer, self.attachmentStatus == "Uploading…" else { return }
                        self.attachmentProgress = progress
                    }
                }
            } else if let attachmentID {
                guard let existing = original.attachments?.first(where: { $0.id == attachmentID }),
                      let selected = cached.attachments?.first(where: { $0.id == attachmentID }),
                      selected.key == existing.key, selected.fileName == existing.fileName else {
                    throw VaultError.message("This attachment changed. Sync and check it before removing it.")
                }
                changedID = attachmentID
                try check()
                try beginServerWrite()
                submitted = true
                try await api.removeAttachment(cipherID: itemID, attachmentID: attachmentID, token: token)
            } else { return false }
            try check()
            attachmentStatus = "Verifying…"; attachmentProgress = nil
            let response = try await api.cipher(id: itemID, token: token)
            try check()
            let saved = try JSONDecoder().decode(EncryptedCipher.self, from: response)
            try AttachmentUpload.validate(saved, itemID: itemID)
            guard saved.key == original.key, saved.reprompt == original.reprompt else {
                throw VaultError.message("The entry changed during the attachment operation. Sync and check it.")
            }
            if let encrypted {
                try AttachmentUpload.verify(saved, itemID: itemID, attachmentID: changedID, encrypted: encrypted)
                // Metadata alone is not evidence that the second upload step succeeded.
                let downloaded = try await api.attachment(cipherID: itemID, attachmentID: changedID, token: token)
                try check()
                guard downloaded == encrypted.contents else { throw VaultError.message("Uploaded file verification failed.") }
            } else {
                guard !(saved.attachments ?? []).contains(where: { $0.id == changedID }) else {
                    throw VaultError.message("Attachment removal could not be verified.")
                }
            }
            let updated = try confirmedCache(base: cache) { root in
                var ciphers = root["ciphers"] as? [[String: Any]] ?? []
                guard let index = ciphers.firstIndex(where: { $0["id"] as? String == itemID }),
                      let object = try JSONSerialization.jsonObject(with: response) as? [String: Any] else {
                    throw VaultError.message("Sync to refresh the entry.")
                }
                ciphers[index] = object; root["ciphers"] = ciphers
            }
            let result = try await decrypt(client, vault: updated)
            try check()
            try persistCache(updated)
            try clearWriteMarker()
            adopt(updated, result)
            return true
        } catch {
            if submitted { attachmentNeedsReview = true }
            if operation == generation {
                self.error = submitted
                    ? "The attachment change was not fully confirmed. Unlock online to sync and check the entry before retrying. If an incomplete upload appears, remove it first."
                    : (error is CancellationError || attachmentOperation != transfer ? nil : safeMessage(error))
            }
            return false
        }
    }

    public func readAttachment(itemID: String, attachmentID: String) async throws -> Data {
        guard !busy, let client, let cache, let item = items.first(where: { $0.id == itemID }),
              canReveal(item) else { throw VaultError.message("Unlock this item first.") }
        busy = true
        let operation = generation
        defer { busy = false }
        do {
            let api = try authenticatedAPI(for: cache)
            defer { api.close() }
            if try await refreshToken(for: cache) != nil {
                let tokens = try await refreshSession(api: api, cache: cache)
                guard operation == generation, canReveal(item) else { throw CancellationError() }
                accessToken = tokens.access_token
            }
            guard let token = accessToken else { throw VaultError.message("Sign in again to download attachments.") }
            let response = try cache.response()
            let matches = response.ciphers.filter { $0.id == itemID }
            guard matches.count == 1, let cipher = matches.first,
                  cipher.organizationId == item.organizationID,
                  cipher.deletedDate == nil, cipher.archivedDate == nil, cipher.viewPassword != false,
                  cipher.organizationId == nil || OrganizationEditing.canView(cipher, response: response),
                  item.attachments.contains(where: { $0.id == attachmentID }) else {
                throw VaultError.message("Sync to refresh this attachment.")
            }
            let reader = try await EntryDuplicate.client(for: cipher, vault: cache, unlocked: client)
            try Task.checkCancellation()
            let encryptedCipher = try cipher.sdkValue()
            let view = try await reader.vault().ciphers().decrypt(cipher: encryptedCipher)
            guard let attachment = view.attachments?.first(where: { $0.id == attachmentID }) else {
                throw VaultError.message("Sync to refresh this attachment.")
            }
            guard operation == generation, canReveal(item) else { throw CancellationError() }
            let encrypted = try await api.attachment(cipherID: itemID, attachmentID: attachmentID, token: token)
            try Task.checkCancellation()
            guard operation == generation, canReveal(item) else { throw CancellationError() }
            let data = try await Task.detached(priority: .userInitiated) {
                try reader.vault().attachments().decryptBuffer(cipher: encryptedCipher, attachment: attachment, buffer: encrypted)
            }.value
            try Task.checkCancellation()
            guard operation == generation, canReveal(item) else { throw CancellationError() }
            return data
        } catch is CancellationError { throw CancellationError() }
        catch { throw VaultError.message(safeMessage(error)) }
    }

    public func displayedVerificationCode(itemID: String, at date: Date) throws -> TotpResponse? {
        #if VAULT_STUDIO
        guard isUnlocked, let item = displayItems.first(where: { $0.id == itemID }), let seed = item.totp else { return nil }
        return try makeClient().vault().generateTotp(key: seed, time: date)
        #endif
        guard isUnlocked, let client, let item = displayItems.first(where: { $0.id == itemID }),
              canReveal(item), let seed = item.totp, !seed.isEmpty else { return nil }
        return try client.vault().generateTotp(key: seed, time: date)
    }

    public func verificationCode(itemID: String, at date: Date) throws -> TotpResponse? {
        #if VAULT_STUDIO
        return try displayedVerificationCode(itemID: itemID, at: date)
        #endif
        guard canReleaseMainAppSecrets(), let client, let item = items.first(where: { $0.id == itemID }),
              item.isLogin, item.deletedAt == nil, item.canViewSecrets, !item.requiresMasterPassword,
              let seed = item.totp, !seed.isEmpty else { return nil }
        return try client.vault().generateTotp(key: seed, time: date)
    }
}

extension VaultSession {
    public func duplicateAllowsEditing(_ item: VaultItem) -> Bool {
        guard let cipher = try? cache?.response().ciphers.first(where: { $0.id == item.id }) else { return false }
        return cipher.key != nil && cipher.data == nil
    }

    /// No source writes. Keep the lease across preflight, create and independent
    /// attachment uploads. An uncertain create must be reviewed, never retried.
    public func duplicateEntry(itemID: String, revision: String?, name: String, notes: String?, login: LoginDraft? = nil) async -> String? {
        #if VAULT_STUDIO
        guard let original = items.first(where: { $0.id == itemID }) else { return nil }
        var item = VaultItem(id: UUID().uuidString, name: name, username: original.username, password: original.password,
            notes: notes, uris: original.uris, requiresMasterPassword: false, isLogin: original.isLogin)
        item.type = original.type; item.card = original.card; item.identity = original.identity
        item.database = original.database; item.sshPublicKey = original.sshPublicKey; item.sshFingerprint = original.sshFingerprint
        studioStore(item, properties: EntryProperties(item: original)); return item.id
        #endif
        guard !busy, isUnlocked, let client, let cache, let revision,
              let item = items.first(where: { $0.id == itemID }), item.canDuplicate, canReveal(item) else { return nil }
        busy = true; error = nil; duplicateStatus = "Preparing copy…"
        let operation = generation
        var attemptedWrite = false
        var createdID: String?
        defer { duplicateAPI?.close(); duplicateAPI = nil; duplicateStatus = nil; busy = false }
        func check() throws {
            try Task.checkCancellation()
            guard operation == generation, isUnlocked, hasItemAccess(item) else { throw CancellationError() }
        }
        do {
            let lease = try recovery.acquire()
            defer { lease.release() }
            guard !recovery.required else { throw VaultError.message("Sync and check the previous change before duplicating an entry.") }
            let api = try authenticatedAPI(for: cache)
            duplicateAPI = api
            if try await refreshToken(for: cache) != nil {
                let tokens = try await refreshSession(api: api, cache: cache)
                try check()
                accessToken = tokens.access_token
            }
            guard let token = accessToken else { throw VaultError.message("Sign in again before duplicating an entry.") }
            let raw = try await api.cipher(id: itemID, token: token)
            try check()
            let source = try JSONDecoder().decode(EncryptedCipher.self, from: raw)
            try EntryDuplicate.validate(source)
            guard let cached = try cache.response().ciphers.first(where: { $0.id == itemID }),
                  source.id == itemID, source.revisionDate == revision, source.key == cached.key,
                  source.organizationId == cached.organizationId, source.reprompt == cached.reprompt,
                  Set(source.collectionIds ?? []) == Set(cached.collectionIds ?? []) else {
                throw editingConflict()
            }
            let copyClient = try await EntryDuplicate.client(for: source, vault: cache, unlocked: client)
            let payload = try await EntryDuplicate.payload(raw: raw, name: name, notes: notes, login: login, client: copyClient)
            try check()
            // Pre-download all encrypted files before creating anything. Cap the
            // total memory footprint and fail explicitly instead of omitting files.
            var files: [(name: String, key: String, bytes: Data)] = []
            var total = 0
            guard (source.attachments?.count ?? 0) <= 50 else {
                throw VaultError.message("Duplicate supports up to 50 attachments per entry.")
            }
            for attachment in source.attachments ?? [] {
                guard let id = attachment.id, let fileName = attachment.fileName, let key = attachment.key,
                      let size = attachment.size.flatMap(Int.init), size >= 0,
                      size <= AttachmentUpload.encryptedLimit, total + size <= 50 * 1_024 * 1_024 else {
                    throw VaultError.message("These attachments cannot all be copied. Duplicate supports files up to 10 MB and 50 MB in total; older attachments must first be updated in Bitwarden.")
                }
                duplicateStatus = "Preparing attachment \(files.count + 1) of \(source.attachments?.count ?? 0)…"
                let bytes = try await api.attachment(cipherID: itemID, attachmentID: id, token: token)
                try check()
                guard bytes.count == size else { throw VaultError.message("An attachment changed. Sync before duplicating this entry.") }
                total += bytes.count
                files.append((fileName, key, bytes))
            }
            // Downloads may take time; recheck permission and the source snapshot.
            let fresh = try JSONDecoder().decode(EncryptedCipher.self, from: await api.cipher(id: itemID, token: token))
            try check(); try EntryDuplicate.validate(fresh)
            guard fresh.id == source.id, fresh.revisionDate == source.revisionDate,
                  fresh.key == source.key, fresh.reprompt == source.reprompt,
                  fresh.organizationId == source.organizationId,
                  Set(fresh.collectionIds ?? []) == Set(source.collectionIds ?? []) else {
                throw VaultError.message("This entry changed while preparing its copy. Sync and try again.")
            }
            duplicateStatus = "Creating copy…"
            try beginServerWrite(); attemptedWrite = true
            let response = try await api.duplicateCipher(payload: payload, token: token)
            try check()
            let created = try EntryDuplicate.verify(saved: response, payload: payload, sourceID: itemID)
            try Self.validateSavedID(created.id, updating: nil, existing: cache.response().ciphers.map(\.id))
            createdID = created.id
            var copiedFiles: [(id: String, name: String, key: String, size: Int)] = []
            for (index, file) in files.enumerated() {
                duplicateStatus = "Copying attachment \(index + 1) of \(files.count)…"
                let reservation = try await api.reserveAttachment(cipherID: created.id, fileName: file.name,
                    key: file.key, size: file.bytes.count, token: token)
                try check()
                guard reservation.cipherResponse.id == created.id, reservation.cipherResponse.key == source.key,
                      reservation.cipherResponse.organizationId == source.organizationId,
                      let attachment = reservation.cipherResponse.attachments?.first(where: { $0.id == reservation.attachmentId }),
                      attachment.fileName == file.name, attachment.key == file.key,
                      Int(attachment.size ?? "") == file.bytes.count,
                      !copiedFiles.contains(where: { $0.id == reservation.attachmentId }) else {
                    throw VaultError.message("The copied attachment's destination could not be verified.")
                }
                try await api.uploadAttachment(cipherID: created.id, attachmentID: reservation.attachmentId,
                    encrypted: file.bytes, token: token) { _ in }
                try check()
                let downloaded = try await api.attachment(cipherID: created.id, attachmentID: reservation.attachmentId, token: token)
                try check()
                guard downloaded == file.bytes else { throw VaultError.message("The copied attachment could not be verified.") }
                copiedFiles.append((reservation.attachmentId, file.name, file.key, file.bytes.count))
            }
            duplicateStatus = "Verifying copy…"
            let saved = files.isEmpty ? response : try await api.cipher(id: created.id, token: token)
            try check()
            let confirmed = try EntryDuplicate.verify(saved: saved, payload: payload, sourceID: itemID)
            guard confirmed.id == created.id, (confirmed.attachments?.count ?? 0) == files.count,
                  copiedFiles.allSatisfy({ file in confirmed.attachments?.contains(where: {
                      $0.id == file.id && $0.fileName == file.name && $0.key == file.key && Int($0.size ?? "") == file.size
                  }) == true }) else { throw VaultError.message("Not all attachments were copied.") }
            let updated = try confirmedCache(base: cache, cipher: saved, updating: nil)
            let result = try await decrypt(client, vault: updated)
            try check()
            guard result.items.contains(where: { $0.id == created.id }) else {
                throw VaultError.message("The copied entry could not be opened.")
            }
            try persistCache(updated); try clearWriteMarker()
            adopt(updated, result)
            if item.requiresMasterPassword { grantAccess(created.id) }
            await updateCodeSuggestions()
            return created.id
        } catch {
            if operation == generation {
                if attemptedWrite {
                    lock()
                    self.error = createdID == nil
                        ? "The copy was not confirmed. Unlock online and check for a new entry before trying again."
                        : "A new entry was created, but its copy is incomplete or unverified. Unlock online, check that new entry and its attachments, and move it to Trash before retrying. The original is unchanged."
                } else if !(error is CancellationError) { self.error = safeMessage(error) }
            }
            return nil
        }
    }

    func checkPendingEdit(_ itemID: String?) throws {
        guard let itemID, let cache, let queue = try pendingStore.load() else { return }
        try queue.validate(vault: cache)
        guard !queue.changes.contains(where: { $0.itemID == itemID }) else {
            throw VaultError.message("This entry has a pending change. Open Pending changes to review it before editing the server version.")
        }
    }

    private func pendingBase(itemID: String?, revision: String?, vault: EncryptedVault) throws -> Data? {
        if let disk = try loadCache(), !Self.sameCache(disk, vault) {
            throw VaultError.message("The saved vault changed in another window. Sync before saving this draft.")
        }
        guard let itemID else { return nil }
        try checkPendingEdit(itemID)
        let root = try JSONSerialization.jsonObject(with: vault.sync) as? [String: Any]
        guard let object = (root?["ciphers"] as? [[String: Any]])?.first(where: { $0["id"] as? String == itemID }),
              let revision, object["revisionDate"] as? String == revision,
              let item = items.first(where: { $0.id == itemID }), canReveal(item), item.database == nil else { throw editingConflict() }
        let raw = try JSONSerialization.data(withJSONObject: object)
        _ = try VaultPendingChanges.validatePayload(raw)
        return raw
    }

    func enqueueOffline(itemID: String?, revision: String?,
                                encrypt: (Data?) async throws -> Data) async throws -> UUID {
        guard case .fullVault = readScope, let cache, let client, isUnlocked, !recovery.required else {
            throw VaultError.message("Open Vault to save offline changes after checking any previous save.")
        }
        let operation = generation
        let lease = try recovery.acquire(); defer { lease.release() }
        let raw = try pendingBase(itemID: itemID, revision: revision, vault: cache)
        let payload = try await VaultPendingChanges.Change.preparedPayload(encrypt(raw), itemID: itemID)
        _ = try await VaultReader.pendingItem(payload, client: client)
        guard operation == generation, isUnlocked, !Task.isCancelled else { throw CancellationError() }
        var queue = try pendingStore.load() ?? VaultPendingChanges(vault: cache)
        try queue.validate(vault: cache)
        let kind: VaultPendingChanges.Change.Kind
        if let itemID {
            guard let revision else { throw editingConflict() }
            kind = .update(itemID: itemID, revision: revision)
        } else { kind = .create }
        let change = VaultPendingChanges.Change(id: UUID(), kind: kind, payload: payload)
        try change.validateMetadata()
        if queue.isEmpty { queue.account.userKeyID = try await VaultPendingChanges.keyID(client: client) }
        guard operation == generation, isUnlocked, !Task.isCancelled else { throw CancellationError() }
        queue.changes.append(change)
        try pendingStore.admit(.draft(change), in: queue)
        syncIssue = .offline; error = nil
        await refreshPendingChanges()
        return change.id
    }

    public func refreshPendingChanges() async {
        #if VAULT_STUDIO
        return
        #endif
        guard case .fullVault = readScope, let client, let cache, isUnlocked else { return }
        let operation = generation
        do {
            guard let queue = try pendingStore.load() else {
                pendingItems = []; pendingFolders = []; isolatedPending = []; pendingIssue = nil; pendingOverBudget = false
                return
            }
            try queue.validateAccount(vault: cache)
            let review = try await queue.inspect(client: client, vault: cache, generation: operation)
            guard operation == generation, isUnlocked else { return }
            pendingOverBudget = queue.payloadSize > pendingStore.limit
            if review.openedAny { try queue.validate(vault: cache) }
            pendingItems = review.items
            pendingFolders = review.folders
            isolatedPending = review.isolated
            if pendingOverBudget {
                pendingIssue = "Offline storage is full. Sync or discard a change to make space."
            } else if review.isolated.contains(where: { $0.reason == .legacy }) {
                pendingIssue = "Review older drafts before saving them as new entries."
            } else if !review.isolated.isEmpty {
                pendingIssue = "Vault kept the changes it could not open on this device. Review each one before discarding it."
            } else if !review.invalidReviews.isEmpty {
                pendingIssue = "A saved server comparison could not be opened. Review the draft against the latest version."
            } else { pendingIssue = nil }
        } catch is CancellationError { return }
        catch {
            if operation == generation {
                pendingItems = []; pendingFolders = []; isolatedPending = []; pendingOverBudget = false
                pendingIssue = safeMessage(error)
            }
        }
    }

    public func savePendingLogin(_ draft: LoginDraft, pending: PendingVaultItem) async -> Bool {
        #if VAULT_STUDIO
        let saved = await saveLogin(draft, itemID: pending.item.id, revision: nil)
        if saved { pendingItems.removeAll { $0.id == pending.id } }; return saved
        #endif
        guard let client else { return false }
        return await updatePending(pending) { raw in try await LoginDraft.payload(raw: raw, draft: draft, client: client) }
    }

    public func savePendingProperties(_ draft: EntryProperties, pending: PendingVaultItem) async -> Bool {
        #if VAULT_STUDIO
        let saved = await saveProperties(draft, itemID: pending.item.id, revision: nil) != nil
        if saved { pendingItems.removeAll { $0.id == pending.id } }; return saved
        #endif
        guard let client else { return false }
        return await updatePending(pending) { raw in try await EntryProperties.payload(raw: raw, draft: draft, client: client) }
    }

    public func savePendingRecord(_ draft: RecordDraft, pending: PendingVaultItem) async -> Bool {
        #if VAULT_STUDIO
        let saved = await saveRecord(draft, itemID: pending.item.id, revision: nil) != nil
        if saved { pendingItems.removeAll { $0.id == pending.id } }; return saved
        #endif
        guard draft.database == nil, let client else { return false }
        return await updatePending(pending) { raw in try await RecordDraft.payload(raw: raw, draft: draft, client: client) }
    }

    public func savePendingSSHKey(_ draft: SSHKeyDraft, pending: PendingVaultItem) async -> Bool {
        #if VAULT_STUDIO
        let saved = await saveSSHKey(draft, itemID: pending.item.id, revision: nil)
        if saved { pendingItems.removeAll { $0.id == pending.id } }; return saved
        #endif
        guard isUnlocked, !busy, let client, pending.item.type == .sshKey else { return false }
        do { try checkSSHFingerprint(draft.replacement?.fingerprint, excluding: pending.existingID, editing: pending.id) }
        catch { self.error = safeMessage(error); return false }
        return await updatePending(pending) { raw in try await SSHKeyDraft.payload(raw: raw, draft: draft, client: client) }
    }

    private func updatePending(_ pending: PendingVaultItem, encrypt: (Data) async throws -> Data) async -> Bool {
        guard isUnlocked, !busy, canReviewPending(pending), let cache, let client else { return false }
        busy = true; let operation = generation
        defer { busy = false }
        do {
            let lease = try recovery.acquire(); defer { lease.release() }
            guard !recovery.required, var queue = try pendingStore.load(),
                  let index = queue.changes.firstIndex(where: { $0.id == pending.id }),
                  queue.changes[index].state == .queued, queue.changes[index].editVersion == pending.editVersion else {
                throw VaultError.message("This pending draft changed or was synced. Close the editor and open the latest entry.")
            }
            try queue.validate(vault: cache)
            let payload = try await VaultPendingChanges.Change.preparedPayload(
                encrypt(queue.changes[index].payload), itemID: queue.changes[index].itemID)
            _ = try await VaultReader.pendingItem(payload, client: client)
            guard operation == generation, isUnlocked, !Task.isCancelled else { return false }
            queue.changes[index].payload = payload; queue.changes[index].editVersion = UUID()
            try queue.changes[index].validateMetadata()
            try pendingStore.admit(.draft(queue.changes[index]), in: queue)
            error = nil; await refreshPendingChanges()
            return true
        } catch { if operation == generation { self.error = safeMessage(error) }; return false }
    }

    public func conflictReview(for pending: PendingVaultItem) throws -> VaultConflict {
        #if VAULT_STUDIO
        if let studioConflict, studioConflict.id == pending.id { return studioConflict }
        #endif
        guard isUnlocked, !pendingOverBudget, case .fullVault = readScope, pending.state == .conflict,
              pendingItems.contains(where: { $0.id == pending.id && $0.editVersion == pending.editVersion && $0.state == .conflict }),
              canReviewPending(pending), let itemID = pending.existingID, let cache,
              let current = items.first(where: { $0.id == itemID }), current.database == nil,
              current.canViewSecrets, canReveal(current), current.type == pending.item.type else {
            throw VaultError.message("This entry is no longer available for comparison. You can keep the local draft or save it as a separate entry.")
        }
        let root = try JSONSerialization.jsonObject(with: cache.sync) as? [String: Any]
        guard let object = (root?["ciphers"] as? [[String: Any]])?.first(where: { $0["id"] as? String == itemID }) else { throw VaultConflict.changed }
        let raw = try JSONSerialization.data(withJSONObject: object)
        _ = try VaultPendingChanges.validatePayload(raw)
        var review = VaultConflict(pending: pending, server: current, serverPayload: raw)
        if current.type == .sshKey {
            guard let queue = try pendingStore.load(),
                  let change = queue.changes.first(where: { $0.id == pending.id && $0.editVersion == pending.editVersion }) else { throw VaultConflict.changed }
            try queue.validate(vault: cache)
            let local = try JSONDecoder().decode(EncryptedCipher.self, from: change.payload).sshKey
            let remote = try JSONDecoder().decode(EncryptedCipher.self, from: raw).sshKey
            review.sshCiphertextChanged = local?.privateKey != remote?.privateKey || local?.publicKey != remote?.publicKey || local?.keyFingerprint != remote?.keyFingerprint
        }
        return review
    }

    /// Rebase only explicit choices. Publication retains the existing uncertain-write
    /// recovery path and rechecks the reviewed encrypted snapshot before sending.
    public func resolveConflict(_ review: VaultConflict, choices: [VaultConflict.Field: VaultConflict.Side]) async -> Bool {
        #if VAULT_STUDIO
        pendingItems.removeAll { $0.id == review.id }; studioAction("Resolved demo conflict"); return true
        #endif
        guard isUnlocked, !busy, case .fullVault = readScope, let cache, let client else { return false }
        busy = true; let operation = generation
        defer { busy = false }
        do {
            let lease = try recovery.acquire(); defer { lease.release() }
            guard !recovery.required, var queue = try pendingStore.load(),
                  let index = queue.changes.firstIndex(where: { $0.id == review.id }),
                  queue.changes[index].state == .conflict,
                  queue.changes[index].editVersion == review.pending.editVersion,
                  let itemID = queue.changes[index].itemID, canReviewPending(review.pending),
                  review.differences.allSatisfy({ choices[$0] != nil }),
                  Set(choices.keys).isSubset(of: Set(review.differences)) else { throw VaultConflict.changed }
            try queue.validate(vault: cache)
            guard Self.sameCache(try loadCache(), cache) else { throw VaultConflict.changed }
            let api = try authenticatedAPI(for: cache); defer { api.close() }
            func refresh() async throws {
                try checkAfterSync(operation)
                guard try await refreshToken(for: cache) != nil else { throw VaultSyncIssue.signInRequired }
                let tokens = try await refreshSession(api: api, cache: cache)
                try checkAfterSync(operation)
                accessToken = tokens.access_token
            }
            if accessToken == nil { try await refresh() }
            let fresh: Data
            do { fresh = try await api.cipher(id: itemID, token: accessToken!) }
            catch let failure as VaultHTTPError where failure.status == 401 {
                try await refresh()
                fresh = try await api.cipher(id: itemID, token: accessToken!)
            }
            try checkAfterSync(operation)
            try VaultConflict.requireSameServer(fresh, review.serverPayload)
            if choices.values.contains(.local) {
                let payload = try await review.payload(local: queue.changes[index].payload, fresh: fresh, choices: choices, client: client)
                _ = try await VaultReader.pendingItem(payload, client: client)
                try checkAfterSync(operation)
                let cipher = try VaultPendingChanges.validatePayload(fresh)
                queue.changes[index] = .init(id: review.id,
                    kind: .update(itemID: itemID, revision: cipher.revisionDate, reviewedServer: fresh), payload: payload)
                try queue.changes[index].validateMetadata()
                try pendingStore.admit(.draft(queue.changes[index]), in: queue)
            } else { try pendingStore.remove(review.id) }
            error = nil; await refreshPendingChanges()
            return true
        } catch {
            if operation == generation, !(error is CancellationError) {
                switch VaultSyncIssue.classify(error) {
                case .offline: self.error = "Connect to the server and refresh the comparison before applying choices. Your local changes are still saved."
                case .signInRequired: self.error = "Sign in again and refresh the comparison. Your local changes are still saved."
                default: self.error = safeMessage(error)
                }
            }
            return false
        }
    }

    /// Call under the write lease. A queue ID survives edits, conflict transitions
    /// and conversion to a new entry, so the ID alone cannot authorize either action.
    private func reviewedChange(_ reviewed: VaultPendingChanges.Change.Snapshot, in cache: EncryptedVault)
        throws -> (VaultPendingChanges, Int) {
        guard let queue = try pendingStore.load(),
              let index = queue.changes.firstIndex(where: { $0.snapshot(in: generation) == reviewed }) else {
            throw VaultError.message("This draft changed or was synced. Review the latest pending changes and try again.")
        }
        try queue.validateAccount(vault: cache)
        return (queue, index)
    }

    public func discardPendingChange(_ reviewed: VaultPendingChanges.Change.Snapshot) async {
        #if VAULT_STUDIO
        pendingItems.removeAll { $0.snapshot == reviewed }; studioAction("Discarded demo change"); return
        #endif
        guard isUnlocked, !busy, case .fullVault = readScope, let cache else { return }
        busy = true; defer { busy = false }
        do {
            let lease = try recovery.acquire(); defer { lease.release() }
            let (stored, index) = try reviewedChange(reviewed, in: cache)
            guard let item = pendingItems.first(where: { $0.snapshot == reviewed }),
                  item.payloadDigest == SHA256.hash(data: stored.changes[index].payload) else {
                throw VaultError.message("Review the latest pending changes before discarding this draft.")
            }
            guard !recovery.required, Self.sameCache(try loadCache(), cache) else { throw VaultConflict.changed }
            try pendingStore.remove(reviewed.id)
            error = nil
        } catch { self.error = safeMessage(error) }
        await refreshPendingChanges()
    }

    /// Reopen under the write lease. A stale dialog cannot discard a replacement
    /// with the same ID, a recovered record, or any of its neighbours.
    public func discardIsolated(_ reviewed: IsolatedPendingChange) async {
        guard isUnlocked, !busy, case .fullVault = readScope, let cache, let client else { return }
        busy = true; let operation = generation
        defer { busy = false }
        do {
            let lease = try recovery.acquire(); defer { lease.release() }
            let stale = VaultError.message("This change is no longer the one you reviewed. Check Pending changes again.")
            guard !recovery.required, Self.sameCache(try loadCache(), cache),
                  isolatedPending.contains(reviewed), let queue = try pendingStore.load() else { throw stale }
            try queue.validateAccount(vault: cache)
            let current = try await queue.inspect(client: client, vault: cache)
            guard operation == generation, isUnlocked, !Task.isCancelled else { return }
            guard current.isolated.contains(reviewed) else { throw stale }
            guard !recovery.required, Self.sameCache(try loadCache(), cache) else { throw stale }
            try pendingStore.remove(filename: reviewed.filename)
            error = nil
        } catch { if operation == generation { self.error = safeMessage(error) } }
        if operation == generation { await refreshPendingChanges() }
    }

    public struct LegacyReview: Sendable {
        public let record: IsolatedPendingChange
        public let item: VaultItem
        fileprivate let session: UUID
    }

    private func legacyChange(_ record: IsolatedPendingChange, in queue: VaultPendingChanges,
                              cache: EncryptedVault) throws -> LegacyDraft {
        try queue.validateAccount(vault: cache)
        guard record.reason == .legacy, isolatedPending.contains(record),
              let stored = queue.reviews.first(where: { $0.id == record.id }), queue.digests[stored.id] == record.digest else {
            throw VaultError.message("This draft changed. Review the latest pending changes.")
        }
        return stored
    }

    public func canDisplayLegacy(_ review: LegacyReview) -> Bool {
        guard isUnlocked, generation == review.session, case .fullVault = readScope, isolatedPending.contains(review.record),
              !ownsWriteMarker, !review.item.requiresMasterPassword, review.item.canViewSecrets else { return false }
        if let source = items.first(where: { $0.id == review.item.id }) { return hasItemAccess(source) }
        return !trash.contains { $0.id == review.item.id && $0.requiresMasterPassword }
    }

    public func canRevealLegacy(_ review: LegacyReview) -> Bool {
        guard canDisplayLegacy(review), canReleaseMainAppSecrets(), let cache,
              let queue = try? pendingStore.load() else { return false }
        return (try? legacyChange(review.record, in: queue, cache: cache)) != nil
    }

    public func reviewLegacy(_ record: IsolatedPendingChange) async -> LegacyReview? {
        guard !busy, case .fullVault = readScope, canReleaseMainAppSecrets(), let client, let cache else { return nil }
        let operation = generation
        do {
            guard let queue = try pendingStore.load() else { throw VaultConflict.changed }
            let change = try legacyChange(record, in: queue, cache: cache)
            let item = try await change.open(client: client)
            let review = LegacyReview(record: record, item: item, session: operation)
            guard operation == generation, !Task.isCancelled, canRevealLegacy(review) else { throw VaultConflict.changed }
            error = nil
            return review
        } catch {
            if operation == generation {
                self.error = safeMessage(error)
                await refreshPendingChanges()
            }
            return nil
        }
    }

    /// The reviewed digest covers the entire original record, including the
    /// operation metadata. Replace it atomically only after the copy verifies.
    public func saveLegacyAsNew(_ review: LegacyReview) async -> Bool {
        guard !busy, canDisplayLegacy(review), canReleaseMainAppSecrets(), let client, let cache else { return false }
        busy = true
        defer { busy = false }
        let operation = generation
        do {
            let lease = try recovery.acquire(); defer { lease.release() }
            guard !recovery.required, var queue = try pendingStore.load() else { throw VaultConflict.changed }
            try queue.validate(vault: cache)
            let source = try legacyChange(review.record, in: queue, cache: cache)
            let item = try await source.open(client: client)
            guard item.id == review.item.id else { throw VaultConflict.changed }
            let payload = try await VaultPendingChanges.copyPayload(source.payload, itemID: item.id, folders: folders, client: client)
            let copy = VaultPendingChanges.Change(id: source.id, kind: .create, payload: payload)
            try copy.validateMetadata()
            let checked = try await VaultReader.pendingItem(payload, client: client)
            guard operation == generation, !Task.isCancelled, canDisplayLegacy(review),
                  canReleaseMainAppSecrets(), Self.sameCache(try loadCache(), cache) else { throw CancellationError() }
            try checkSSHFingerprint(checked.sshFingerprint, excluding: nil)
            queue.reviews.removeAll { $0.id == source.id }
            queue.changes.append(copy)
            try pendingStore.admit(.draft(copy), in: queue)
            error = nil
            await refreshPendingChanges()
            return operation == generation
        } catch {
            if operation == generation {
                self.error = safeMessage(error)
                await refreshPendingChanges()
            }
            return false
        }
    }

    /// Resolve a revision conflict by keeping the server entry and making a new
    /// personal copy. Never turn an uncertain POST into an automatic retry.
    @discardableResult
    public func keepPendingAsNew(_ reviewed: VaultPendingChanges.Change.Snapshot) async -> Bool {
        #if VAULT_STUDIO
        guard let pending = pendingItems.first(where: { $0.snapshot == reviewed }) else { return false }
        _ = await duplicateEntry(itemID: pending.item.id, revision: nil, name: pending.item.name + " copy", notes: pending.item.notes)
        pendingItems.removeAll { $0.snapshot == reviewed }; return true
        #endif
        guard isUnlocked, !busy, case .fullVault = readScope, let cache, let client else { return false }
        busy = true; let operation = generation
        defer { busy = false }
        do {
            let lease = try recovery.acquire(); defer { lease.release() }
            let (stored, index) = try reviewedChange(reviewed, in: cache)
            try stored.validate(vault: cache)
            var queue = stored
            guard reviewed.state == .conflict,
                  let pending = pendingItems.first(where: { $0.snapshot == reviewed }), canReviewPending(pending) else {
                throw VaultError.message("This draft is no longer available to copy. Review the latest pending changes.")
            }
            try checkSSHFingerprint(pending.item.sshFingerprint, excluding: nil, editing: pending.id)
            let payload = try await VaultPendingChanges.copyPayload(queue.changes[index].payload,
                itemID: pending.item.id, folders: folders, client: client)
            guard operation == generation, !Task.isCancelled, canReviewPending(pending) else { return false }
            queue.changes[index] = .init(id: reviewed.id, kind: .create, payload: payload)
            try queue.changes[index].validateMetadata()
            try pendingStore.admit(.draft(queue.changes[index]), in: queue)
            error = nil
        } catch {
            if operation == generation {
                self.error = safeMessage(error)
                await refreshPendingChanges()
            }
            return false
        }
        await refreshPendingChanges()
        return operation == generation
    }

    private func publishPendingChanges() async {
        guard case .fullVault = readScope, !busy, isUnlocked, let client, let initial = cache,
              let token = accessToken else { return }
        do {
            guard let pending = try pendingStore.load(), !pending.changes.isEmpty else { return }
        } catch { pendingIssue = safeMessage(error); return }
        busy = true; let operation = generation
        defer { busy = false }
        let coordinator = VaultWriteCoordinator(session: self, client: client, cache: initial, recovery: recovery)
        do {
            try await coordinator.withLease(using: token) { connection in
                guard var queue = try pendingStore.load() else { return }
                try queue.validate(vault: initial)
                try requireWriteBase(initial)
                @MainActor func markConflict(_ id: UUID) throws {
                    try coordinator.check()
                    guard !pendingEditors.values.contains(id), let index = queue.changes.firstIndex(where: { $0.id == id }) else { return }
                    queue.changes[index].state = .conflict
                    try pendingStore.put(.draft(queue.changes[index]), in: queue)
                }
                let review = try await queue.inspect(client: client, vault: initial)
                for change in queue.changes {
                    try coordinator.check()
                    guard !pendingEditors.values.contains(change.id),
                          let pending = review.items.first(where: { $0.id == change.id }) else { continue }
                    guard let currentCache = self.cache else { throw CancellationError() }
                    if review.invalidReviews.contains(change.id) {
                        try markConflict(change.id)
                        continue
                    }
                    // A fresh full sync precedes this path, including after recovery.
                    if try VaultPendingChanges.confirmed(change, in: currentCache) != nil {
                        try pendingStore.remove(change.id)
                        continue
                    }
                    guard change.state == .queued else {
                        // Recovery sync is done (no marker) and found no exact match.
                        // Hand it to the review flow; never resend it automatically.
                        if change.state == .uncertain { try markConflict(change.id) }
                        continue
                    }
                    if pending.item.type == .sshKey {
                        do { try checkSSHFingerprint(pending.item.sshFingerprint, excluding: change.itemID, includeDrafts: false) }
                        catch {
                            try markConflict(change.id)
                            self.error = safeMessage(error)
                            continue
                        }
                    }
                    let outcome = try await coordinator.publish(change, base: currentCache, connection: connection) {
                        // A sheet may have opened during the item or folder fetch.
                        guard !pendingEditors.values.contains(change.id) else { return false }
                        var submitted = change
                        submitted.state = .uncertain
                        try pendingStore.put(.draft(submitted), in: queue)
                        return true
                    } remove: {
                        try pendingStore.remove(change.id)
                    }
                    if outcome == .conflict { try markConflict(change.id) }
                }
            }
            await refreshPendingChanges()
            await updateCodeSuggestions()
        } catch {
            if operation == generation {
                if coordinator.needsRecovery { lock(); self.error = "An offline save needs checking. Unlock online to refresh the vault. It will not be sent again automatically." }
                // A queue awaiting a key check is reported in Pending changes, not as a sync failure.
                else if error is VaultPendingKeyError { await refreshPendingChanges() }
                else if !(error is CancellationError) { syncIssue = VaultSyncIssue.classify(error); await refreshPendingChanges() }
            }
        }
    }

}

// Folder batches share the encrypted pending store, cross-process write lease and
// uncertain-write recovery used by entry editing. A batch is never an atomic server write.
extension VaultSession {
    public func previewFolderDeletion(_ folder: VaultFolder) throws -> FolderDeletionPreview {
        #if VAULT_STUDIO
        return FolderDeletionPreview(session: generation, folder: folder, entries: items.filter { $0.folderID == folder.id }.map {
            .init(id: $0.id, name: $0.name, source: Data(), alreadyTrashed: false, issue: nil)
        })
        #endif
        guard isUnlocked, !busy, case .fullVault = readScope, let cache,
              folders.contains(where: { $0.id == folder.id && $0.encryptedName == folder.encryptedName }) else {
            throw PendingFolderDeletion.changed
        }
        let queue = try pendingStore.load()
        if let queue { try queue.validate(vault: cache) }
        guard !(queue?.folderDeletions ?? []).contains(where: { $0.folderID == folder.id }) else {
            throw VaultError.message("This folder already has a pending deletion. Review it in Pending changes first.")
        }
        let raw = try PendingFolderDeletion.objects(cache)
        var entries: [FolderDeletionPreview.Entry] = []
        for (id, source) in raw {
            let cipher = try PendingFolderDeletion.cipher(source)
            guard cipher.folderId == folder.id else { continue }
            let item = (items + trash).first { $0.id == id }
            var issue: String?
            if let item, (item.canViewSecrets || cipher.deletedDate != nil && cipher.viewPassword != false), !item.requiresMasterPassword, item.database == nil,
               cipher.organizationId == nil, (cipher.collectionIds ?? []).isEmpty, (cipher.reprompt ?? 0) == 0, cipher.archivedDate == nil,
               cipher.edit != false, cipher.permissions?.delete != false,
               cipher.key != nil, cipher.data == nil, [1, 2, 3, 4, 5].contains(cipher.type) {
                if cipher.deletedDate == nil, (try? VaultPendingChanges.validatePayload(source)) == nil {
                    issue = "This entry cannot be changed offline."
                }
            } else { issue = "Restricted or unsupported entry. Move it in Bitwarden before deleting this folder." }
            if cipher.organizationId != nil { issue = "Move this shared entry to No folder online before deleting the folder." }
            if (queue?.changes ?? []).contains(where: { $0.itemID == id }) { issue = "Sync or resolve this entry's pending edit first." }
            entries.append(.init(id: id, name: item.flatMap { ($0.canViewSecrets || cipher.deletedDate != nil && cipher.viewPassword != false) && !$0.requiresMasterPassword ? $0.name : nil } ?? "Restricted entry",
                                 source: source, alreadyTrashed: cipher.deletedDate != nil, issue: issue))
        }
        // Include drafts newly assigned to this folder, even when absent from its server membership.
        for change in queue?.changes ?? [] {
            guard let cipher = try? JSONDecoder().decode(EncryptedCipher.self, from: change.payload) else { continue }
            if cipher.folderId == folder.id, !entries.contains(where: { $0.id == cipher.id }) {
                entries.append(.init(id: cipher.id, name: "Pending entry", source: change.payload, alreadyTrashed: false,
                                     issue: "Sync or resolve this entry's pending edit first."))
            }
        }
        return FolderDeletionPreview(session: generation, folder: folder,
            entries: entries.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending })
    }

    public func deleteFolder(_ preview: FolderDeletionPreview, destination: FolderEntryDestination) async -> FolderDeletionResult {
        #if VAULT_STUDIO
        let members = Set(preview.entries.map(\.id))
        for index in items.indices where members.contains(items[index].id) { items[index].folderID = nil }
        if destination == .trash {
            for id in members { _ = await setTrashed(itemID: id, trashed: true) }
        }
        folders.removeAll { $0.id == preview.folder.id }; studioAction("Deleted demo folder")
        return .init(id: nil, completed: members.count, total: members.count, deleted: true, issue: nil)
        #endif
        var staged = false
        do {
            guard !busy, isUnlocked, generation == preview.session, let cache, let client,
                  preview.canApply else { throw PendingFolderDeletion.changed }
            let fresh = try previewFolderDeletion(preview.folder)
            busy = true
            do {
                defer { busy = false }
                let lease = try recovery.acquire(); defer { lease.release() }
                guard !recovery.required, Self.sameCache(try loadCache(), cache) else { throw PendingFolderDeletion.changed }
                guard fresh.canApply, Set(fresh.entries.map(\.id)) == Set(preview.entries.map(\.id)),
                      try fresh.entries.allSatisfy({ entry in
                          guard let old = preview.entries.first(where: { $0.id == entry.id }) else { return false }
                          return try PendingFolderDeletion.same(entry.source, old.source)
                      }) else { throw PendingFolderDeletion.changed }
                var members: [PendingFolderDeletion.Member] = []
                for entry in preview.entries {
                    let state: PendingFolderDeletion.FolderMemberState
                    if entry.alreadyTrashed {
                        // No move is needed. The DELETE alone removes its folder link.
                        state = destination == .trash ? .alreadyTrashed(source: entry.source) : .confirmed(try .init(entry.source))
                    } else if destination == .noFolder {
                        guard let item = items.first(where: { $0.id == entry.id }) else { throw PendingFolderDeletion.changed }
                        var properties = EntryProperties(item: item); properties.folderID = nil
                        let payload = try await EntryProperties.payload(raw: entry.source, draft: properties, client: client)
                        state = .pendingMove(source: entry.source, destination: payload)
                    } else { state = .pendingTrash(source: entry.source) }
                    guard isUnlocked, generation == preview.session, !Task.isCancelled else { throw CancellationError() }
                    members.append(.init(id: entry.id, state: state))
                }
                var queue = try pendingStore.load() ?? VaultPendingChanges(vault: cache)
                try queue.validate(vault: cache)
                if queue.isEmpty { queue.account.userKeyID = try await VaultPendingChanges.keyID(client: client) }
                guard isUnlocked, generation == preview.session, !Task.isCancelled else { throw CancellationError() }
                let job = PendingFolderDeletion(id: preview.id, folderID: preview.folder.id,
                    encryptedName: preview.folder.encryptedName, destination: destination, members: members,
                    memberCount: members.count)
                try job.validateMetadata()
                queue.folderDeletions.append(job)
                try pendingStore.admit(.deleteFolder(job), in: queue); staged = true
                await refreshPendingChanges()
            }
            await sync(force: true)
            let job = try pendingStore.load()?.folderDeletions.first { $0.id == preview.id }
            return .init(id: job?.id, completed: job?.completed ?? preview.entries.count, total: preview.entries.count,
                         deleted: job == nil, issue: job == nil ? nil : job?.status)
        } catch {
            return .init(id: staged ? preview.id : nil, completed: 0, total: preview.entries.count, deleted: false, issue: safeMessage(error))
        }
    }

    /// Stopping removes only unsubmitted work; confirmed server changes stay.
    public func stopFolderDeletion(_ reviewed: PendingFolderDeletion) async {
        guard isUnlocked, !busy, let cache else { return }
        busy = true; defer { busy = false }
        do {
            let lease = try recovery.acquire(); defer { lease.release() }
            guard !recovery.required else { throw VaultError.message("Sync to check the unconfirmed write before stopping the remaining changes.") }
            guard let queue = try pendingStore.load() else { return }
            try queue.validateAccount(vault: cache)
            guard pendingFolders.contains(where: { $0.job == reviewed }),
                  queue.folderDeletions.contains(reviewed), Self.sameCache(try loadCache(), cache) else { throw PendingFolderDeletion.changed }
            try pendingStore.remove(reviewed.id)
            error = nil; await refreshPendingChanges()
        } catch { self.error = safeMessage(error) }
    }

    private func publishFolderDeletions() async {
        guard case .fullVault = readScope, !busy, isUnlocked, let client, let initial = cache,
              let token = accessToken else { return }
        do { guard !(try pendingStore.load()?.folderDeletions ?? []).isEmpty else { return } }
        catch { pendingIssue = safeMessage(error); return }
        busy = true; let operation = generation
        var submitted = false
        defer { busy = false }
        do {
            let lease = try recovery.acquire(); defer { lease.release() }
            guard !recovery.required, Self.sameCache(try loadCache(), initial), let queue = try pendingStore.load() else { return }
            try queue.validate(vault: initial)
            let api = try authenticatedAPI(for: initial); defer { api.close() }
            func check() throws {
                guard generation == operation, isUnlocked, !Task.isCancelled else { throw CancellationError() }
            }
            func readServer() async throws -> EncryptedVault {
                let sync = try await api.sync(token: token); try check()
                let response = try await Self.decodeSync(sync); try check()
                try await validateProfile(response.profile, for: initial)
                let updated = EncryptedVault(version: initial.version, server: initial.server, email: initial.email,
                    kdf: initial.kdf, encryptedKey: initial.encryptedKey, encryptedPrivateKey: initial.encryptedPrivateKey, sync: sync, syncedAt: .now, epoch: initial.epoch)
                let result = try await decrypt(client, vault: updated, response: response); try check()
                try persistCache(updated); authorizedItems.removeAll(); repromptAttempts.removeAll()
                adopt(updated, result)
                return updated
            }
            let review = try await queue.inspect(client: client, vault: initial)
            for summary in review.folders {
                try check()
                var job = summary.job
                if job.state == .conflict { continue }
                func saveJob() throws {
                    job.editVersion = UUID()
                    try job.validateMetadata()
                    try pendingStore.put(.deleteFolder(job), in: queue)
                }
                func removeJob() throws { try pendingStore.remove(job.id) }
                do {
                    var current = try await readServer()
                    var objects = try PendingFolderDeletion.objects(current)
                    let folder = try current.response().folders?.first { $0.id == job.folderID }
                    // Reconcile submitted members before a rename or competing draft can
                    // cause a conflict. An unresolved write stays queued for recovery.
                    for i in job.members.indices where job.members[i].state.submitted {
                        if let raw = objects[job.members[i].id], try job.confirm(i, raw: raw) {
                            try saveJob()
                        }
                    }
                    if job.members.contains(where: { $0.state.submitted }) { continue }
                    // The folder DELETE reply may have been lost. Never resend it.
                    if folder == nil, job.state == .uncertain {
                        try job.validateReceipts(in: objects, afterDeletion: true)
                        guard try job.members.allSatisfy({ member in
                            guard let raw = objects[member.id], try PendingFolderDeletion.cipher(raw).folderId == nil else { return false }
                            return try member.matches(raw, afterDeletion: true)
                        }) else { throw PendingFolderDeletion.changed }
                        try removeJob(); continue
                    }
                    if job.state == .uncertain {
                        guard folder?.name == job.encryptedName else { throw PendingFolderDeletion.changed }
                        continue
                    }
                    let ids = Set(job.members.map(\.id))
                    guard !review.items.contains(where: {
                        ids.contains($0.existingID ?? "") || $0.item.folderID == job.folderID
                    }) else { throw PendingFolderDeletion.changed }
                    func checkMembership() throws {
                        guard try current.response().folders?.first(where: { $0.id == job.folderID })?.name == job.encryptedName else {
                            throw PendingFolderDeletion.changed
                        }
                        try job.validateMetadata()
                        try job.validateReceipts(in: objects)
                        let actual = try Set(objects.compactMap { id, raw in try PendingFolderDeletion.cipher(raw).folderId == job.folderID ? id : nil })
                        // Every reviewed member must still match, including its
                        // folder ID. Reject extra members outside that set too.
                        guard actual.isSubset(of: ids) else { throw PendingFolderDeletion.changed }
                        for member in job.members {
                            guard let raw = objects[member.id], try member.matches(raw) else {
                                throw PendingFolderDeletion.changed
                            }
                        }
                    }
                    try checkMembership()
                    for i in job.members.indices where !job.members[i].completed {
                        try check()
                        let member = job.members[i]
                        let raw = try await api.cipher(id: member.id, token: token); try check()
                        guard try member.matches(raw) else { throw PendingFolderDeletion.changed }
                        // Validate again at the write boundary; permissions must not be inferred from a stale UI.
                        let cipher = try VaultPendingChanges.validatePayload(raw)
                        guard cipher.permissions?.delete != false else { throw PendingFolderDeletion.changed }
                        try job.validateMetadata()
                        try job.submit(i); try saveJob()
                        try beginServerWrite(); submitted = true
                        if case .pendingMove(_, let payload) = member.state {
                            let saved = try await api.updateCipher(id: member.id, payload: payload, token: token)
                            let verified = try EntryProperties.verify(saved: saved, payload: payload)
                            try Self.validateSavedID(verified.id, updating: member.id, existing: [])
                        } else { try await api.setTrashed(id: member.id, trashed: true, token: token) }
                        try check()
                        current = try await readServer(); objects = try PendingFolderDeletion.objects(current)
                        guard let saved = objects[member.id], try job.confirm(i, raw: saved) else { throw PendingFolderDeletion.changed }
                        try saveJob()
                        try clearWriteMarker(); submitted = false
                        revokeSafariSession?()
                        try checkMembership()
                    }
                    // Fresh membership and folder-name checks immediately before deletion.
                    current = try await readServer(); objects = try PendingFolderDeletion.objects(current)
                    try checkMembership(); try check()
                    guard job.completed == job.members.count else { throw PendingFolderDeletion.changed }
                    try job.transition(to: .uncertain); try saveJob()
                    try beginServerWrite(); submitted = true
                    try await api.deleteFolder(id: job.folderID, token: token); try check()
                    current = try await readServer(); objects = try PendingFolderDeletion.objects(current)
                    guard try !(current.response().folders ?? []).contains(where: { $0.id == job.folderID }),
                          try job.members.allSatisfy({ member in
                              guard let raw = objects[member.id], try PendingFolderDeletion.cipher(raw).folderId == nil else { return false }
                              return try member.matches(raw, afterDeletion: true)
                          }) else { throw PendingFolderDeletion.changed }
                    try removeJob(); try clearWriteMarker(); submitted = false
                } catch {
                    if submitted { throw error }
                    if error is VaultError || (error as? VaultHTTPError)?.status == 404 ||
                        (error as? PendingFailure) == .damaged {
                        // A changed receipt affects this operation only. Inspection
                        // will isolate it, and a later matching sync cannot resume it.
                        if job.members.contains(where: { $0.state.submitted }) { continue }
                        try job.transition(to: .conflict)
                        try saveJob()
                    } else { throw error }
                }
            }
            await refreshPendingChanges(); await updateCodeSuggestions()
        } catch {
            if operation == generation {
                if submitted { lock(); self.error = "Folder changes need checking. Unlock online to sync. Unconfirmed writes will not be sent again automatically." }
                else if error is VaultPendingKeyError { await refreshPendingChanges() }
                else if !(error is CancellationError) { syncIssue = VaultSyncIssue.classify(error); await refreshPendingChanges() }
            }
        }
    }
}

extension VaultSession {
    public var sharedCreationCollections: [VaultCollection] {
        guard let response = try? cache?.response() else { return [] }
        return collections.filter { collection in
            let destination = SharedDestination(organizationID: collection.organizationID, collectionIDs: [collection.id])
            return (try? OrganizationEditing.validate(destination, in: response)) != nil
        }
    }
    public func sharedDestination(collectionID: String) -> SharedDestination? {
        sharedCreationCollections.first { $0.id == collectionID }.map {
            SharedDestination(organizationID: $0.organizationID, collectionIDs: [$0.id])
        }
    }

    private enum SharedDraft {
        case login(LoginDraft), note(RecordDraft), properties(EntryProperties)
        var properties: EntryProperties? {
            switch self { case .login(let value): value.properties; case .note(let value): value.properties; case .properties(let value): value }
        }
        func payload(raw: Data?, client: Client, destination: SharedDestination) async throws -> Data {
            switch self {
            case .login(let draft): return try await LoginDraft.payload(raw: raw, draft: draft, client: client, shared: destination)
            case .note(let draft): return try await RecordDraft.payload(raw: raw, draft: draft, client: client, shared: destination)
            case .properties(let draft):
                guard let raw else { throw VaultError.message(OrganizationEditing.restricted) }
                return try await EntryProperties.payload(raw: raw, draft: draft, client: client, organizationID: destination.organizationID)
            }
        }
    }

    /// Shared writes never enter the offline queue. A fresh membership snapshot
    /// precedes encryption; a full sync verifies content and rights after submission.
    private func saveShared(_ draft: SharedDraft, itemID: String?, revision: String?, destination: SharedDestination?) async -> String? {
        guard case .fullVault = readScope, !busy, isUnlocked, let client, let cache else { return nil }
        guard syncIssue != .offline else { error = OrganizationEditing.offline; return nil }
        let baseline = try? cache.response().ciphers.first { $0.id == itemID }
        let target = destination ?? baseline.flatMap(OrganizationEditing.destination)
        guard let target else { error = OrganizationEditing.restricted; return nil }
        if let itemID {
            guard let item = items.first(where: { $0.id == itemID }), item.sharedEditable,
                  canReveal(item), revision != nil else { error = OrganizationEditing.restricted; return nil }
        }
        busy = true; error = nil; let operation = generation
        var submitted = false
        defer { busy = false }
        func check() throws {
            guard operation == generation, isUnlocked, !Task.isCancelled else { throw CancellationError() }
        }
        do {
            let lease = try recovery.acquire(); defer { lease.release() }
            guard !recovery.required else { throw VaultError.message("Sync and check the previous save before editing.") }
            try checkPendingEdit(itemID)
            guard Self.sameCache(try loadCache(), cache) else { throw editingConflict() }
            let api = try authenticatedAPI(for: cache); defer { api.close() }
            if try await refreshToken(for: cache) != nil {
                let tokens = try await refreshSession(api: api, cache: cache); try check(); accessToken = tokens.access_token
            }
            guard let token = accessToken else { throw VaultError.message("Sign in again before saving shared entries.") }
            func readServer() async throws -> (vault: EncryptedVault, response: SyncResponse) {
                let sync = try await api.sync(token: token); try check()
                let response = try await Self.decodeSync(sync); try check()
                try await validateProfile(response.profile, for: cache)
                return (EncryptedVault(version: cache.version, server: cache.server, email: cache.email, kdf: cache.kdf,
                    encryptedKey: cache.encryptedKey, encryptedPrivateKey: cache.encryptedPrivateKey, sync: sync, syncedAt: .now, epoch: cache.epoch), response)
            }
            let (fresh, response) = try await readServer()
            // Refresh permissions in the visible model immediately, so an open
            // editor closes and clears its draft if access has been revoked.
            let read = try await decrypt(client, vault: fresh, response: response); try check()
            do { try persistCache(fresh) } catch { lock(); throw error }
            authorizedItems.removeAll(); adopt(fresh, read)
            revokeSafariSession?(); await updateCodeSuggestions(); try check()
            let source = response.ciphers.first { $0.id == itemID }
            try OrganizationEditing.validate(target, in: response, cipher: source)
            let oldOrg = try cache.response().profile.organizations?.filter { $0.id == target.organizationID }
            let newOrg = response.profile.organizations?.filter { $0.id == target.organizationID }
            guard oldOrg?.count == 1, oldOrg?.first?.key == newOrg?.first?.key else { throw editingConflict() }
            var raw: Data?
            if let itemID {
                guard let source, let baseline, source.revisionDate == revision, source.key == baseline.key,
                      source.organizationId == baseline.organizationId,
                      Set(source.collectionIds ?? []) == Set(baseline.collectionIds ?? []),
                      items.contains(where: { $0.id == itemID && $0.sharedEditable }) else { throw editingConflict() }
                let objects = try PendingFolderDeletion.objects(fresh)
                let original = try PendingFolderDeletion.objects(cache)
                guard let synced = objects[itemID], let reviewed = original[itemID],
                      try OrganizationEditing.sameCipher(synced, reviewed) else { throw editingConflict() }
                let current = try await api.cipher(id: itemID, token: token); try check()
                guard try OrganizationEditing.sameCipher(current, synced) else { throw editingConflict() }
                raw = current
            }
            let orgClient = try await EntryDuplicate.client(organizationID: target.organizationID, vault: fresh, unlocked: client)
            try check()
            if let folder = draft.properties?.folderID { try await verifyFolder(folder, api: api, token: token, client: client) }
            let payload = try await draft.payload(raw: raw, client: orgClient, destination: target); try check()
            let encoded = try JSONDecoder().decode(EncryptedCipher.self, from: payload)
            try OrganizationEditing.validate(target, in: response, cipher: encoded)
            try beginServerWrite(); submitted = true
            let saved: Data
            if let itemID { saved = try await api.updateCipher(id: itemID, payload: payload, token: token) }
            else { saved = try await api.duplicateCipher(payload: payload, token: token) }
            try check()
            let verified = try EntryProperties.verify(saved: saved, payload: payload, organizationID: target.organizationID)
            try Self.validateSavedID(verified.id, updating: itemID, existing: response.ciphers.map(\.id))
            let (updated, confirmedResponse) = try await readServer()
            guard let confirmed = confirmedResponse.ciphers.first(where: { $0.id == verified.id }),
                  confirmedResponse.profile.organizations?.first(where: { $0.id == target.organizationID })?.key == newOrg?.first?.key,
                  let confirmedRaw = try PendingFolderDeletion.objects(updated)[verified.id] else { throw OrganizationEditingError.unconfirmed }
            try OrganizationEditing.validate(target, in: confirmedResponse, cipher: confirmed)
            _ = try EntryProperties.verify(saved: confirmedRaw, payload: payload, organizationID: target.organizationID)
            _ = try await orgClient.vault().ciphers().decrypt(cipher: confirmed.sdkValue())
            let result = try await decrypt(client, vault: updated, response: confirmedResponse); try check()
            guard result.items.contains(where: { $0.id == verified.id && $0.sharedEditable }) else { throw OrganizationEditingError.unconfirmed }
            try persistCache(updated); try clearWriteMarker()
            adopt(updated, result); syncIssue = nil; revokeSafariSession?(); await updateCodeSuggestions()
            return verified.id
        } catch {
            if operation == generation {
                if submitted { lock(); self.error = "The shared save could not be confirmed. Unlock online and check the entry before trying again. Nothing was queued." }
                else if !(error is CancellationError) {
                    self.error = VaultSyncIssue.classify(error) == .offline ? OrganizationEditing.offline : safeMessage(error)
                }
            }
            return nil
        }
    }
}

private enum OrganizationEditingError: Error { case unconfirmed }
