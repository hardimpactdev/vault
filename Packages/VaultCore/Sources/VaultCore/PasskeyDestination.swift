import Foundation
import BitwardenSdk

public struct PasskeyDestination: Identifiable, Codable, Sendable {
    public let id: String
    public let name: String
    public let username: String
    let revision: String
    let sessionGeneration: UUID
    var reviewToken: UUID?
    public var choice: PasskeySaveChoice {
        .init(reviewed: .init(sessionGeneration: sessionGeneration, itemID: id, revisionDate: revision), reviewToken: reviewToken)
    }
    let hasPasskey: Bool
    public let matchesWebsite: Bool
    let preferred: Bool
    /// A visible personal login can be ineligible without disappearing from the chooser.
    public let unavailableReason: String?

    public init(id: String, name: String, username: String, revision: String, sessionGeneration: UUID,
                reviewToken: UUID? = nil, hasPasskey: Bool, matchesWebsite: Bool, preferred: Bool,
                unavailableReason: String?) {
        self.id = id; self.name = name; self.username = username; self.revision = revision
        self.sessionGeneration = sessionGeneration; self.reviewToken = reviewToken; self.hasPasskey = hasPasskey
        self.matchesWebsite = matchesWebsite; self.preferred = preferred; self.unavailableReason = unavailableReason
    }
    public var canSave: Bool { unavailableReason == nil }

    public static func suggestedID(in destinations: [Self]) -> String? {
        destinations.first(where: { $0.canSave && $0.preferred })?.id
            ?? destinations.first(where: { $0.canSave && $0.matchesWebsite })?.id
    }

    /// Registration supplies an RP domain rather than the original page URL. A saved host
    /// beneath that RP is a destination suggestion only; password fill rules stay unchanged.
    static func matchesRegistration(_ item: VaultItem, rpID: String) -> Bool {
        if DomainMatcher.matches(item, services: ["https://" + rpID]) { return true }
        let rp = rpID.lowercased()
        guard PublicSuffix.baseDomain(rp) != nil else { return false }
        return item.uris.contains { uri in
            guard uri.match == nil || uri.match == .domain || uri.match == .host,
                  let address = uri.uri, let url = URLComponents(string: address),
                  url.scheme?.lowercased() == "https", url.user == nil, url.password == nil,
                  let host = url.host?.lowercased(), host.hasSuffix("." + rp),
                  PublicSuffix.baseDomain(host) == PublicSuffix.baseDomain(rp) else { return false }
            return true
        }
    }

    @MainActor public static func list(vault: VaultSession, request: PasskeyRegistrationRequest) -> [Self] {
        guard vault.canReleaseCredentials(), let raw = vault.cache?.sync,
              let root = try? JSONSerialization.jsonObject(with: raw) as? [String: Any],
              let objects = root["ciphers"] as? [[String: Any]] else { return [] }
        let items = Dictionary(vault.items.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return objects.compactMap { object in
            guard let id = object["id"] as? String, let item = items[id], item.isLogin,
                  item.organizationID == nil, item.deletedAt == nil,
                  let bytes = try? JSONSerialization.data(withJSONObject: object),
                  let cipher = try? JSONDecoder().decode(EncryptedCipher.self, from: bytes) else { return nil }
            let credentials = (object["login"] as? [String: Any])?["fido2Credentials"] as? [[String: Any]] ?? []
            let matches = matchesRegistration(item, rpID: request.rpID)
            let reason: String?
            if item.requiresMasterPassword { reason = "Master-password reprompt logins cannot store passkeys." }
            else if !item.canEdit || !vault.hasItemAccess(item) { reason = "This login is not editable." }
            else if (try? PasskeyRegistration.validateTarget(bytes)) == nil {
                reason = cipher.key == nil
                    ? "This older login has data Vault cannot safely upgrade."
                    : "This login cannot safely store a passkey."
            }
            else { reason = nil }
            return Self(id: id, name: item.name, username: item.username ?? "", revision: cipher.revisionDate,
                sessionGeneration: vault.sessionGeneration, reviewToken: vault.itemRevisions[id],
                hasPasskey: !credentials.isEmpty, matchesWebsite: matches,
                preferred: matches && item.username == request.userName && reason == nil,
                unavailableReason: reason)
        }.sorted {
            if $0.matchesWebsite != $1.matchesWebsite { return $0.matchesWebsite }
            if $0.canSave != $1.canSave { return $0.canSave }
            if $0.preferred != $1.preferred { return $0.preferred }
            let order = $0.name.localizedCaseInsensitiveCompare($1.name)
            return order == .orderedSame ? $0.id < $1.id : order == .orderedAscending
        }
    }
}
