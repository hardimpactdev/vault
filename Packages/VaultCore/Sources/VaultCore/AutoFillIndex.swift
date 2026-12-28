import AuthenticationServices
import Foundation

/// The only vault-derived metadata permitted in Apple's persistent index.
/// No item names, usernames, URL paths/queries, passwords, seeds or codes.
enum AutoFillIndex {
    // Extensions can request removal even though only the publishing app owns
    // the local hasCodeSuggestionIndex flag and can reliably access the store.
    static let pendingCleanupKey = "vault.pendingCodeSuggestionCleanup"

    static func identities(for items: [VaultItem]) -> [ASOneTimeCodeCredentialIdentity] {
        var seen = Set<String>()
        var identities: [ASOneTimeCodeCredentialIdentity] = []
        for item in items where item.isLogin && item.canViewSecrets && !item.requiresMasterPassword && !(item.totp ?? "").isEmpty {
            guard let id = UUID(uuidString: item.id)?.uuidString.lowercased() else { continue }
            for uri in item.uris {
                // A domain suggestion cannot enforce a path-specific/regex rule.
                // Leave these items available through the manual provider picker.
                guard uri.match == nil || uri.match == .domain || uri.match == .host,
                      let value = uri.uri, let url = URLComponents(string: value),
                      url.scheme?.lowercased() == "https",
                      url.user == nil, url.password == nil,
                      url.port == nil || url.port == 443,
                      let domain = url.host?.lowercased(), !domain.isEmpty else { continue }
                // Keep the saved host: reducing it to a base domain loses the
                // origin needed for same-account OTP continuation. Domain
                // identities cannot preserve nonstandard ports; use the picker.
                let suggestionDomain = domain
                guard seen.insert(id + "|" + suggestionDomain).inserted else { continue }
                identities.append(ASOneTimeCodeCredentialIdentity(
                    serviceIdentifier: ASCredentialServiceIdentifier(identifier: suggestionDomain, type: .domain),
                    label: "Vault code", recordIdentifier: id))
            }
        }
        return identities
    }

    @MainActor static func isEnabled() async -> Bool {
        await ASCredentialIdentityStore.shared.state().isEnabled
    }

    /// The session validates ownership after the asynchronous state lookup.
    @MainActor static func replace(items: [VaultItem]) async throws -> String {
        let store = ASCredentialIdentityStore.shared
        let identities: [any ASCredentialIdentity] = identities(for: items)
        // Record intent before the asynchronous write, including crash/failure cases.
        UserDefaults.standard.set(true, forKey: "hasCodeSuggestionIndex")
        try await store.replaceCredentialIdentities(identities)
        return identities.isEmpty ? "No eligible verification codes to suggest." : "Verification-code suggestions are up to date."
    }

    @MainActor static func clear(force: Bool = false) async throws {
        guard force || UserDefaults.standard.bool(forKey: "hasCodeSuggestionIndex") else { return }
        try await ASCredentialIdentityStore.shared.removeAllCredentialIdentities()
        UserDefaults.standard.set(false, forKey: "hasCodeSuggestionIndex")
    }
}

