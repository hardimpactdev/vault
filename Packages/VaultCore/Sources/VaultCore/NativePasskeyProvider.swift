#if os(macOS)
import Foundation
import BitwardenSdk
import AuthenticationServices

public enum NativePasskeyPolicy {
    // A selected credential identifier alone cannot attest presence or verification.
    public static var withoutInteraction: ASExtensionError { ASExtensionError(.userInteractionRequired) }

    public static func canUseDesktop(_ verification: PasskeyVerification) -> Bool {
        verification != .required
    }
}

/// Only the signed credential-provider extension can use this protocol.
/// It receives public metadata and ceremony responses, never SDK keys.
public struct NativePasskeyCeremony: Codable, Equatable, Sendable {
    public let creating: Bool
    let rpID: String
    let clientDataHash: Data
    var allowedIDs: [Data] = []
    var userHandle: Data? = nil
    var userName: String = ""
    var algorithms: [Int64] = []
    var excludedIDs: [Data] = []
    var verification: PasskeyVerification = .preferred

    public init(creating: Bool, rpID: String, clientDataHash: Data, allowedIDs: [Data] = [], userHandle: Data? = nil,
                userName: String = "", algorithms: [Int64] = [], excludedIDs: [Data] = [],
                verification: PasskeyVerification = .preferred) {
        self.creating = creating; self.rpID = rpID; self.clientDataHash = clientDataHash
        self.allowedIDs = allowedIDs; self.userHandle = userHandle; self.userName = userName
        self.algorithms = algorithms; self.excludedIDs = excludedIDs; self.verification = verification
    }
    public var assertion: PasskeyRequest {
        PasskeyRequest(rpID: rpID, clientDataHash: clientDataHash, allowedIDs: allowedIDs, userHandle: userHandle, verification: verification)
    }
    var registration: PasskeyRegistrationRequest {
        PasskeyRegistrationRequest(rpID: rpID, userName: userName, userHandle: userHandle ?? Data(),
            clientDataHash: clientDataHash, algorithms: algorithms, excludedIDs: excludedIDs, verification: verification)
    }
    func validate() throws {
        guard NativePasskeyPolicy.canUseDesktop(verification), userName.utf8.count <= 256, allowedIDs.count <= 64, excludedIDs.count <= 64 else { throw CancellationError() }
        if creating { try registration.validate() } else { try assertion.validate() }
    }
}
/// The outcome case deliberately cannot carry ceremony data. Both cases use
/// the same mutually authenticated bundled-peer socket.
public enum NativePasskeyMessage: Codable, Sendable {
    public enum Operation: String, Codable, Sendable { case assertion, registration }
    public enum Outcome: String, Codable, Sendable { case allowed, failed, cancelled }
    case request(NativePasskeyProviderRequest)
    case outcome(id: UUID, operation: Operation, result: Outcome)

    public var id: String {
        switch self {
        case .request(let request): request.id
        case .outcome(let id, _, _): id.uuidString
        }
    }
}

public struct NativePasskeyProviderRequest: Codable, Sendable {
    var version = 2
    public var id = UUID().uuidString
    public let ceremony: NativePasskeyCeremony
    var token: String? = nil
    var selectedID: String? = nil
    var choice: PasskeySaveChoice? = nil
    public var completing = false
}
public struct NativePasskeyProviderResponse: Codable, Sendable {
    public struct Candidate: Codable, Sendable {
        public let id: String
        public let title: String
        public let username: String
        let revision: Date

        public init(id: String, title: String, username: String, revision: Date) {
            self.id = id; self.title = title; self.username = username; self.revision = revision
        }
    }
    let id: String
    public var status: String
    var token: String? = nil
    public var destinations: [PasskeyDestination]? = nil
    public var candidates: [Candidate]? = nil
    public var credentialID: Data? = nil
    public var userHandle: Data? = nil
    public var signature: Data? = nil
    public var authenticatorData: Data? = nil
    public var attestationObject: Data? = nil
    public var receipt: VaultSession.ProviderReceipt? = nil

    public init(id: String, status: String, token: String? = nil, destinations: [PasskeyDestination]? = nil,
                candidates: [Candidate]? = nil, credentialID: Data? = nil, userHandle: Data? = nil,
                signature: Data? = nil, authenticatorData: Data? = nil, attestationObject: Data? = nil,
                receipt: VaultSession.ProviderReceipt? = nil) {
        self.id = id; self.status = status; self.token = token; self.destinations = destinations
        self.candidates = candidates; self.credentialID = credentialID; self.userHandle = userHandle
        self.signature = signature; self.authenticatorData = authenticatorData
        self.attestationObject = attestationObject; self.receipt = receipt
    }
}

@MainActor public final class NativePasskeyProviderBroker {
    private struct Offer {
        let ceremony: NativePasskeyCeremony
        let revision: UUID
        let revisions: [String: UUID]
        let keys: [NativePasskeyProviderResponse.Candidate]
        let destinations: [PasskeyDestination]
        let until: Date
        let authorized: @Sendable () async -> Bool
    }
    private let vault: VaultSession
    private var offers: [String: Offer] = [:]
    public init(vault: VaultSession) { self.vault = vault }
    public func handle(_ request: NativePasskeyProviderRequest, now: Date = .now) async -> NativePasskeyProviderResponse {
        func reply(_ status: String) -> NativePasskeyProviderResponse { .init(id: request.id, status: status) }
        guard request.version == 2, UUID(uuidString: request.id) != nil else { return reply("error") }
        do {
            try request.ceremony.validate()
            guard vault.isUnlocked else { offers.removeAll(); return reply("locked") }
            offers = offers.filter { $0.value.until > now }
            if !request.completing {
                guard request.token == nil, request.selectedID == nil, request.choice == nil, offers.count < 8 else { return reply("error") }
                try await vault.refreshProviderCache()
                let authorization = try vault.passkeySessionAuthorization()
                let revision = vault.authorizationGeneration
                let revisions = vault.itemRevisions
                let keys = request.ceremony.creating ? [] : try await vault.nativePasskeyCandidates(request.ceremony.assertion)
                let candidates = keys.map { NativePasskeyProviderResponse.Candidate(id: $0.id, title: $0.title,
                    username: $0.info.userNameForUi ?? "", revision: $0.cipher.revisionDate) }
                let destinations = request.ceremony.creating ? PasskeyDestination.list(vault: vault, request: request.ceremony.registration) : []
                guard await authorization(), revision == vault.authorizationGeneration else { return reply("locked") }
                let token = UUID().uuidString
                offers[token] = Offer(ceremony: request.ceremony, revision: revision, revisions: revisions, keys: candidates, destinations: destinations,
                    until: now.addingTimeInterval(120), authorized: authorization)
                return .init(id: request.id, status: "ready", token: token, destinations: destinations,
                    candidates: candidates)
            }
            guard let token = request.token, let offer = offers.removeValue(forKey: token),
                  offer.ceremony == request.ceremony, offer.until > now, await offer.authorized(),
                  offer.revision == vault.authorizationGeneration else { return reply("error") }
            if request.ceremony.creating {
                guard request.selectedID == nil else { return reply("error") }
                if let choice = request.choice {
                    guard vault.stillReviewed(choice.itemID, in: offer.revisions),
                          offer.destinations.contains(where: { $0.canSave && $0.choice == choice }) else { return reply("error") }
                }
                guard let result = await vault.registerPasskey(request.ceremony.registration, choice: request.choice),
                      await offer.authorized(), let receipt = vault.providerReceipt(itemID: request.choice?.itemID) else { return reply("error") }
                return .init(id: request.id, status: "ok", credentialID: result.credentialId,
                    authenticatorData: result.authenticatorData, attestationObject: result.attestationObject, receipt: receipt)
            }
            guard request.choice == nil, let selected = offer.keys.first(where: { $0.id == request.selectedID }) else { return reply("error") }
            // Re-read confirmed storage so a removed or changed credential cannot use an old offer.
            let fresh = try await vault.nativePasskeyCandidates(request.ceremony.assertion)
            guard offer.revision == vault.authorizationGeneration, let key = fresh.first(where: { $0.id == selected.id }),
                  vault.stillReviewed(key.info.cipherId, in: offer.revisions) else { return reply("error") }
            let result = try await vault.assertNativeProviderPasskey(key, request: request.ceremony.assertion, authorized: offer.authorized)
            guard await offer.authorized(), offer.revision == vault.authorizationGeneration,
                  vault.stillReviewed(key.info.cipherId, in: offer.revisions),
                  let receipt = vault.providerReceipt(itemID: key.info.cipherId) else { return reply("locked") }
            return .init(id: request.id, status: "ok", credentialID: result.credentialId, userHandle: result.userHandle,
                signature: result.signature, authenticatorData: result.authenticatorData, receipt: receipt)
        } catch { return reply("error") }
    }
}

public enum NativePasskeyProviderSocket {
    public static func path() throws -> String {
        guard let group = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: VaultStorage.group) else {
            throw VaultLocalSocket.Failure.unavailable
        }
        return group.appendingPathComponent("passkey.sock").path
    }
}
#endif
