import BitwardenSdk
import Foundation
import CryptoKit

enum VaultReadScope: Sendable {
    case fullVault
    /// System AutoFill: logins only.
    case autoFill(recordID: String?)
    /// Safari inline fill is limited to logins, including their one-time codes.
    case browser

    func includes(_ cipher: EncryptedCipher) -> Bool {
        switch self {
        case .fullVault: return true
        case .autoFill(let recordID):
            return cipher.type == 1 && (cipher.reprompt ?? 0) == 0 &&
                (recordID == nil || cipher.id.lowercased() == recordID?.lowercased())
        case .browser:
            return cipher.type == 1 && (cipher.reprompt ?? 0) == 0
        }
    }

    /// Every scope except `fullVault` reads only what it needs: no folders, collections or history.
    var isLimited: Bool {
        if case .fullVault = self { return false }
        return true
    }
}

enum VaultReader {
    struct Result: Sendable {
        var items: [VaultItem] = []
        var trash: [VaultItem] = []
        var sshKeys: [VaultSSHKeyMaterial] = []
        var reviewDigests: [String: Data] = [:]
        var skipped = 0
        var organizations: [VaultOrganization] = []
        var collections: [VaultCollection] = []
        var folders: [VaultFolder] = []
        var unavailableOrganizations = 0
    }

    // Each organization gets a fresh SDK key store, destroyed after this read.
    // The SDK does not clear old org keys when initialized with an empty map.
    // Isolating them also prevents one bad organization key blocking the others.
    static func read(client: Client, response: SyncResponse, scope: VaultReadScope,
                     vault: EncryptedVault? = nil) async throws -> Result {
        let fullVault: Bool
        if case .fullVault = scope { fullVault = true } else { fullVault = false }
        let candidates = response.ciphers.filter { (fullVault || $0.deletedDate == nil) && $0.archivedDate == nil && scope.includes($0) }
        var result = try await readCiphers(client: client, candidates: candidates.filter { $0.organizationId == nil }, includeHistory: fullVault)
        if fullVault {
            let folders = response.folders ?? []
            let counts = Dictionary(grouping: folders, by: \.id).mapValues(\.count)
            for folder in folders where counts[folder.id] == 1 {
                do { result.folders.append(try folder.decrypt(client: client)) }
                catch { result.skipped += 1 }
            }
            result.folders.sort { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        }
        if let vault { result.reviewDigests = reviewDigests(vault.sync) }
        var handled = Set<String>()
        let memberships = response.profile.organizations ?? []
        let counts = Dictionary(grouping: memberships, by: \.id).mapValues(\.count)
        for org in memberships where counts[org.id] == 1 {
            try Task.checkCancellation()
            guard org.isConfirmed, let key = org.key else {
                if org.enabled == true && org.status == 2 { result.unavailableOrganizations += 1 }
                continue
            }
            let ciphers = candidates.filter { $0.organizationId == org.id }
            if scope.isLimited, ciphers.isEmpty { continue }
            handled.insert(org.id)
            do {
                guard let vault else { throw VaultError.message("Organization cache metadata is missing.") }
                let isolated = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
                isolated.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
                try await isolated.platform().loadFlags(flags: ["pm-34500-strict-cipher-decryption": true])
                try await isolated.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
                    userId: response.profile.id, kdfParams: vault.kdf.sdkValue(), email: vault.email,
                    accountCryptographicState: .v1(privateKey: vault.encryptedPrivateKey),
                    method: .decryptedKey(decryptedUserKey: client.crypto().getUserEncryptionKey()), upgradeToken: nil))
                try await isolated.crypto().initializeOrgCrypto(req: InitOrgCryptoRequest(organizationKeys: [org.id: key]))
                result.organizations.append(org)
                let collections: [EncryptedCollection]
                if case .fullVault = scope { collections = response.collections ?? [] } else { collections = [] }
                for collection in collections where collection.organizationId == org.id {
                    do {
                        let view = try isolated.collections().decrypt(collection: collection.sdkValue())
                        result.collections.append(VaultCollection(id: collection.id, organizationID: org.id,
                            name: view.name, readOnly: view.readOnly, hidePasswords: view.hidePasswords, manage: view.manage))
                    } catch { result.skipped += 1 }
                }
                let visible = ciphers.filter { cipher in
                    if scope.isLimited { return OrganizationEditing.canView(cipher, response: response) }
                    return true
                }
                let restricted = Set(ciphers.filter { !OrganizationEditing.canView($0, response: response) }.map(\.id))
                let batch = try await readCiphers(client: isolated, candidates: visible, includeHistory: fullVault, restricted: restricted)
                result.items += batch.items.map { original in
                    var item = original
                    if let cipher = ciphers.first(where: { $0.id == item.id }) {
                        item.serverAllowsEdit = OrganizationEditing.canWrite(cipher, response: response)
                        item.sharedEditable = item.database == nil && OrganizationEditing.canEdit(cipher, response: response)
                    }
                    return item
                }; result.trash += batch.trash; result.sshKeys += batch.sshKeys; result.skipped += batch.skipped
            } catch is CancellationError { throw CancellationError() }
            catch { result.skipped += ciphers.count; result.unavailableOrganizations += 1 }
        }
        result.skipped += candidates.filter { $0.organizationId.map { !handled.contains($0) } ?? false }.count
        try Task.checkCancellation()
        result.items.sort {
            let order = $0.name.localizedCaseInsensitiveCompare($1.name)
            return order == .orderedSame ? $0.id < $1.id : order == .orderedAscending
        }
        result.trash.sort { ($0.deletedAt ?? .distantPast) > ($1.deletedAt ?? .distantPast) }
        result.organizations.sort { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        result.collections.sort { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        return result
    }

    /// Compute off the main actor during decryption. Keep unknown encrypted fields
    /// (including SSH and passkey private bytes), but exclude presentation metadata.
    /// Ambiguous documents never reuse an earlier review.
    static func reviewDigests(_ bytes: Data) -> [String: Data] {
        typealias Object = [String: Any]
        guard let root = try? JSONSerialization.jsonObject(with: bytes) as? Object,
              let rows = root["ciphers"] as? [Object], let profile = root["profile"] as? Object,
              let canonical = try? JSONSerialization.data(withJSONObject: root, options: .sortedKeys),
              let members = EncryptedVault.memberCount(bytes),
              members == EncryptedVault.memberCount(canonical) else { return [:] }
        let organizations = Dictionary(grouping: profile["organizations"] as? [Object] ?? []) { $0["id"] as? String }
        let collections = Dictionary(grouping: root["collections"] as? [Object] ?? []) { $0["id"] as? String }
        var result: [String: Data] = [:], seen = Set<String>()
        for var row in rows {
            guard let id = row["id"] as? String else { continue }
            guard seen.insert(id).inserted else { result[id] = nil; continue }
            row.removeValue(forKey: "favorite")
            row.removeValue(forKey: "revisionDate")
            var review: Object = ["cipher": row]
            if let org = row["organizationId"] as? String {
                review["membership"] = organizations[org]
                review["collections"] = (row["collectionIds"] as? [String] ?? []).flatMap { collections[$0] ?? [] }
            }
            if let data = try? JSONSerialization.data(withJSONObject: review, options: .sortedKeys) {
                result[id] = Data(SHA256.hash(data: data))
            }
        }
        return result
    }

    /// A Database and a plain note have the same wire type. Check the completed
    /// encrypted draft with the same reader that presents it after a restart.
    static func pendingItem(_ payload: Data, client: Client) async throws -> VaultItem {
        let cipher: EncryptedCipher
        do { cipher = try VaultPendingChanges.validatePayload(payload) }
        catch is DecodingError { throw PendingFailure.damaged }
        catch { throw PendingFailure.unsupported }
        let result = try await readCiphers(client: client, candidates: [cipher], includeHistory: true)
        guard let item = result.items.first else { throw PendingFailure.unreadable }
        guard item.database == nil else { throw PendingFailure.database }
        return item
    }

    // A fixed worker count bounds extension memory and SDK concurrency.
    private static func readCiphers(client: Client, candidates: [EncryptedCipher], includeHistory: Bool, restricted: Set<String> = []) async throws -> Result {
        let workers = min(4, candidates.count)
        guard workers > 0 else { return Result() }
        return try await withThrowingTaskGroup(of: Result.self) { group in
            for worker in 0..<workers {
                group.addTask {
                    var result = Result()
                    for index in stride(from: worker, to: candidates.count, by: workers) {
                        try Task.checkCancellation()
                        let cipher = candidates[index]
                        do {
                            let allowed = cipher.organizationId == nil ? cipher.viewPassword != false : (cipher.viewPassword == true && !restricted.contains(cipher.id))
                            let readsHistory = includeHistory && cipher.deletedDate == nil && allowed
                            let history = cipher.passwordHistory ?? []
                            var historyUnavailable = readsHistory && history.contains { $0.sdkValue() == nil }
                            let view: CipherView
                            do {
                                view = try await client.vault().ciphers().decrypt(cipher: cipher.sdkValue(includeHistory: readsHistory))
                            } catch is CancellationError { throw CancellationError() }
                            catch {
                                guard readsHistory, !history.isEmpty else { throw error }
                                // A damaged history record must not hide a usable login.
                                view = try await client.vault().ciphers().decrypt(cipher: cipher.sdkValue())
                                historyUnavailable = true
                            }
                            let fields = allowed ? (view.fields ?? []) : []
                            let item = VaultItem(id: cipher.id, name: view.name,
                                username: view.login?.username, password: allowed ? view.login?.password : nil,
                                notes: allowed ? view.notes : nil, uris: view.login?.uris ?? [],
                                requiresMasterPassword: view.reprompt != .none,
                                totp: allowed ? view.login?.totp : nil,
                                passkeyCount: cipher.login?.fido2Credentials?.count ?? 0,
                                passkeyCreated: cipher.login?.fido2Credentials?.firstCreated,
                                fields: fields, isLogin: view.type == .login,
                                card: allowed ? view.card : nil, identity: allowed ? view.identity : nil,
                                attachments: cipher.organizationId == nil ? (view.attachments ?? []).compactMap { attachment in
                                    guard let id = attachment.id else { return nil }
                                    return VaultAttachment(id: id, name: attachment.fileName ?? "Attachment", size: attachment.sizeName)
                                } : [], unreadableAttachmentCount: cipher.organizationId == nil ? (view.attachmentDecryptionFailures?.count ?? 0) : 0,
                                type: view.type, organizationID: cipher.organizationId, collectionIDs: cipher.collectionIds ?? [],
                                canViewSecrets: allowed, serverAllowsEdit: cipher.edit ?? (cipher.organizationId == nil),
                                database: allowed ? DatabaseConnection.parse(type: view.type, fields: fields) : nil,
                                sshPublicKey: allowed ? view.sshKey?.publicKey : nil,
                                sshFingerprint: allowed ? view.sshKey?.fingerprint : nil,
                                passwordHistory: allowed ? (view.passwordHistory ?? []) : [], deletedAt: view.deletedDate,
                                serverAllowsDelete: cipher.permissions?.delete ?? true, serverAllowsRestore: cipher.permissions?.restore ?? true,
                                historyUnavailable: historyUnavailable, favorite: cipher.favorite ?? false, folderID: cipher.folderId,
                                rawURIMatches: cipher.login?.uris?.map(\.match) ?? [], cipherRevision: cipher.revisionDate,
                                repromptPolicy: cipher.reprompt, viewPassword: cipher.viewPassword,
                                // The mutation checks the entire raw shape before upgrading a keyless login.
                                supportsPasswordUpdate: cipher.data == nil && (cipher.key != nil ||
                                    (cipher.type == 1 && (cipher.attachments ?? []).isEmpty && (cipher.login?.fido2Credentials?.count ?? 0) == 0)))
                            if cipher.deletedDate == nil { result.items.append(item) }
                            else {
                                // Trash is a recovery list, never a second source of fillable secrets.
                                result.trash.append(VaultItem(id: item.id, name: item.name, username: nil, password: nil,
                                    notes: nil, uris: [], requiresMasterPassword: item.requiresMasterPassword,
                                    isLogin: item.isLogin, type: item.type, organizationID: item.organizationID,
                                    collectionIDs: item.collectionIDs, canViewSecrets: false,
                                    serverAllowsEdit: item.serverAllowsEdit, deletedAt: view.deletedDate,
                                    serverAllowsDelete: item.serverAllowsDelete, serverAllowsRestore: item.serverAllowsRestore))
                            }
                            if cipher.deletedDate == nil, allowed, view.reprompt == .none, let key = view.sshKey {
                                result.sshKeys.append(VaultSSHKeyMaterial(id: cipher.id, name: view.name, privateKey: key.privateKey))
                            }
                        } catch is CancellationError { throw CancellationError() }
                        catch { result.skipped += 1 }
                    }
                    return result
                }
            }
            var combined = Result()
            for try await batch in group {
                combined.items.append(contentsOf: batch.items)
                combined.trash.append(contentsOf: batch.trash)
                combined.sshKeys.append(contentsOf: batch.sshKeys)
                combined.skipped += batch.skipped
            }
            return combined
        }
    }
}
