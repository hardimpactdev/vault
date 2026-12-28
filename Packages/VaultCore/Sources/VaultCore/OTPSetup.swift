import Foundation
import BitwardenSdk

enum OTPSecret {
    static func normalize(_ value: String) throws -> String {
        guard value.utf8.count <= 8192 else { throw VaultError.message("The authenticator setup value is too long.") }
        if value.lowercased().hasPrefix("otpauth:") {
            guard let url = URL(string: value) else { throw VaultError.message("Invalid setup link.") }
            return try OTPSetup(url: url).uri
        }
        let steam = value.lowercased().hasPrefix("steam://")
        return try (steam ? "steam://" : "") + base32(steam ? String(value.dropFirst(8)) : value)
    }

    static func base32(_ input: String) throws -> String {
        let invalid = VaultError.message("Enter a Base32 setup key with at least 80 bits.")
        guard input.utf8.allSatisfy({ $0 < 128 }) else { throw invalid }
        let value = input.filter { $0 != " " && $0 != "-" }.uppercased()
        let symbols = value.prefix { $0 != "=" }
        let padding = value.dropFirst(symbols.count)
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)
        let bits = symbols.count * 5
        guard bits >= 80, let expected = [0: 0, 2: 6, 4: 4, 5: 3, 7: 1][symbols.count % 8],
              padding.isEmpty || (padding.count == expected && padding.allSatisfy({ $0 == "=" })),
              symbols.utf8.allSatisfy(alphabet.contains), let last = symbols.utf8.last,
              let index = alphabet.firstIndex(of: last), index & ((1 << (bits % 8)) - 1) == 0 else { throw invalid }
        return String(symbols)
    }
}

// Setup secrets live in memory only. Never log the incoming URL.
public struct OTPSetup: Identifiable, Sendable {
    public let id = UUID()
    public let uri: String
    public let label: String
    public let issuer: String?

    public init(url: URL) throws {
        guard url.absoluteString.utf8.count <= 8192,
              var parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
              parts.scheme?.lowercased() == "otpauth", parts.host?.lowercased() == "totp",
              parts.user == nil, parts.password == nil, parts.port == nil, parts.fragment == nil else {
            throw VaultError.message("This code setup link is not supported. Use a TOTP setup link.")
        }
        let query = parts.queryItems ?? []
        // Validate the transport format; code generation and all cryptography stay in the SDK.
        for key in ["secret", "algorithm", "digits", "period", "issuer"] {
            guard query.filter({ $0.name == key }).count <= 1,
                  query.filter({ $0.name == key }).allSatisfy({ !($0.value ?? "").isEmpty }) else {
                throw VaultError.message("The code setup link contains duplicate settings.")
            }
        }
        guard let secret = query.first(where: { $0.name == "secret" })?.value else {
            throw VaultError.message("The code setup link has an invalid secret.")
        }
        if let algorithm = query.first(where: { $0.name == "algorithm" })?.value {
            guard ["SHA1", "SHA256", "SHA512"].contains(algorithm.uppercased()) else {
                throw VaultError.message("This code algorithm is not supported.")
            }
        }
        if let digits = query.first(where: { $0.name == "digits" })?.value {
            guard ["6", "8"].contains(digits) else { throw VaultError.message("This code length is not supported.") }
        }
        if let period = query.first(where: { $0.name == "period" })?.value {
            guard let value = Int(period), (1...300).contains(value) else {
                throw VaultError.message("This code refresh period is not supported.")
            }
        }
        let normalized = try OTPSecret.base32(secret)
        if secret != normalized {
            parts.queryItems = query.map { $0.name == "secret" ? URLQueryItem(name: "secret", value: normalized) : $0 }
        }
        guard let canonical = parts.url else { throw VaultError.message("Invalid setup link.") }
        uri = canonical.absoluteString
        label = String(parts.path.dropFirst()).isEmpty ? "Verification code" : String(parts.path.dropFirst())
        issuer = query.first(where: { $0.name == "issuer" })?.value
    }
}

public struct OTPLoginSelection: Sendable {
    public var id: String?
    public private(set) var search = ""

    public init(id: String? = nil, search: String = "") {
        self.id = id; self.search = search
    }

    public func candidates(in items: [VaultItem]) -> [VaultItem] {
        items.filter {
            OTPUpdate.eligible($0) &&
            (search.isEmpty || $0.name.localizedCaseInsensitiveContains(search) ||
             ($0.username?.localizedCaseInsensitiveContains(search) ?? false))
        }
    }

    public func selected(in items: [VaultItem]) -> VaultItem? {
        candidates(in: items).first { $0.id == id }
    }

    public mutating func filter(_ query: String, in items: [VaultItem]) {
        search = query
        id = selected(in: items)?.id
    }
}

/// Captured once when the dialog opens. Never reconstruct it from a later sync.
public struct OTPSetupConfirmation: Sendable {
    let reviewed: ReviewedItemRef
    let name: String
    let username: String?
    public let previousSeed: String?
    var revisionDate: String? { reviewed.revisionDate }

    public init(_ item: VaultItem, in generation: UUID) {
        reviewed = ReviewedItemRef(item, in: generation)
        name = item.name
        username = item.username
        previousSeed = item.totp
    }

    public var title: String {
        let account = username.flatMap { $0.isEmpty ? nil : " (\($0))" } ?? ""
        return "Save this code to \(name)\(account)?"
    }

    func validate(name: String, username: String?, seed: String?, revision: String?) throws {
        guard ExactUTF8.equal(self.name, name), ExactUTF8.equal(self.username, username),
              ExactUTF8.equal(revisionDate, revision) else {
            throw VaultError.message("This login changed. Cancel setup, sync, then choose the account again.")
        }
        guard ExactUTF8.equal(previousSeed, seed) else {
            throw VaultError.message("This login's code changed. Cancel setup, sync, then open the setup link again.")
        }
    }
}

enum OTPUpdate {
    static func eligible(_ item: VaultItem) -> Bool {
        eligible(personal: item.organizationID == nil && item.collectionIDs.isEmpty,
                 editableLogin: item.canEdit, reprompt: item.requiresMasterPassword)
    }

    private static func eligible(personal: Bool, editableLogin: Bool, reprompt: Bool) -> Bool {
        personal && editableLogin && !reprompt
    }

    /// Keep the original encrypted JSON, including fields Vault does not display.
    /// SDK encryption reuses an existing item key, so only its encrypted TOTP is replaced.
    static func payload(raw: Data, seed: String, client: Client) async throws -> Data {
        try await EncryptedRecordMutation.setCode(raw: raw, seed: seed, client: client)
    }
}
