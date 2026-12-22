import Foundation
import BitwardenSdk

/// Swift String equality normalizes Unicode. Preserve the bytes the user
/// typed, including when a draft uses synthesized Equatable.
@propertyWrapper
struct ExactUTF8: Equatable, Sendable {
    var wrappedValue: String

    static func equal(_ lhs: String?, _ rhs: String?) -> Bool {
        switch (lhs, rhs) {
        case (nil, nil): true
        case let (left?, right?): left.utf8.elementsEqual(right.utf8)
        default: false
        }
    }

    static func == (lhs: Self, rhs: Self) -> Bool {
        equal(lhs.wrappedValue, rhs.wrappedValue)
    }
}

typealias ExactPassword = ExactUTF8

/// Capture the displayed row before a dialog or asynchronous save can outlive it.
enum PasswordSaveChoice: Sendable {
    case create(UUID)
    case update(ReviewedItemRef)

    init(accessRevision: UUID, item: VaultItem? = nil) {
        self = item.map { .update(ReviewedItemRef($0, in: accessRevision)) } ?? .create(accessRevision)
    }

    var accessRevision: UUID {
        switch self {
        case .create(let token): token
        case .update(let ref): ref.sessionGeneration
        }
    }

    var reviewed: ReviewedItemRef? {
        if case .update(let ref) = self { return ref }
        return nil
    }
}

struct PasswordSaveRequest: Sendable {
    let service: String
    let username: String
    let password: String

    var website: String {
        get throws {
            guard service.utf8.count <= 8192,
                  let parts = URLComponents(string: service.contains("://") ? service : "https://" + service),
                  let scheme = parts.scheme?.lowercased(), scheme == "https",
                  let host = parts.host, !host.isEmpty, parts.user == nil, parts.password == nil,
                  !password.isEmpty, password.utf8.count <= 65_536, username.utf8.count <= 8192 else {
                throw VaultError.message("This website supplied an unsupported password save request.")
            }
            var origin = URLComponents()
            origin.scheme = scheme; origin.host = host.lowercased(); origin.port = parts.port
            guard let value = origin.string else { throw VaultError.message("Invalid website.") }
            return value
        }
    }

    func matches(_ item: VaultItem) -> Bool {
        PasswordSave.eligible(item) && ExactUTF8.equal(item.username ?? "", username) &&
            DomainMatcher.matches(item, services: [service], exactHostOnly: true)
    }
}

enum PasswordSave {
    // Shared logins can be editable in Vault, but browser and AutoFill
    // updates use the personal item key and cannot edit a collection.
    static func eligible(_ item: VaultItem) -> Bool {
        item.organizationID == nil && item.collectionIDs.isEmpty && item.canEdit &&
            !item.requiresMasterPassword && item.supportsPasswordUpdate
    }

    static func updateTargets(in items: [VaultItem], search: String) -> [VaultItem] {
        items.filter { eligible($0) && (search.isEmpty || $0.name.localizedCaseInsensitiveContains(search) ||
            ($0.username?.localizedCaseInsensitiveContains(search) ?? false)) }
    }

    enum Readiness: Equatable {
        case waiting, ready, retry(VaultSyncIssue?)
    }

    @MainActor static func readiness(of vault: VaultSession, outcome: VaultSession.SyncOutcome?) -> Readiness {
        guard vault.isUnlocked, let outcome, !vault.isSyncing else { return .waiting }
        guard outcome == .adopted, vault.error == nil, vault.syncIssue == nil else { return .retry(vault.syncIssue) }
        return .ready
    }

    /// An explicit update may also replace the username and append one website.
    /// Preserve all other encrypted fields, including unknown ones.
    static func payload(raw: Data?, request: PasswordSaveRequest, client: Client, explicitSelection: Bool = false) async throws -> Data {
        let website = try request.website
        guard let raw else {
            return try await LoginDraft.payload(raw: nil, draft: LoginDraft(
                name: URLComponents(string: website)?.host ?? website, username: request.username,
                password: request.password, websites: website), client: client)
        }
        return try await EncryptedRecordMutation.replacePassword(raw: raw, request: request, website: website,
                                                                  explicitSelection: explicitSelection, client: client)
    }

    static func verify(saved: Data, payload: Data, request: PasswordSaveRequest, client: Client) async throws {
        let (original, view) = try await EncryptedRecordMutation.verified(saved: saved, payload: payload, client: client)
        guard original.organizationId == nil, original.type == 1, original.deletedDate == nil,
              (original.reprompt ?? 0) == 0 else { throw VaultError.message("Unexpected saved login.") }
        guard ExactPassword.equal(view.login?.password, request.password), ExactUTF8.equal(view.login?.username ?? "", request.username) else {
            throw VaultError.message("Saved password verification failed.")
        }
    }
}
