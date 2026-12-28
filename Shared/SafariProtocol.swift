import Foundation

struct SafariFillRequest: Codable, Sendable {
    var version = 1
    var id: String
    var action: String
    var url: String
    var tab: Int
    var document: String
    var mode: String = "login"
    var allowUnlock = false
    var token: String? = nil
    var itemID: String? = nil
    var stage: String? = nil
    var username: String? = nil
    var password: String? = nil
    /// Narrows the exact-host logins of `list`.
    var query: String? = nil
    // Set by the native handler from SFExtensionProfileKey, never JavaScript.
    var profile: String = "default"

    var origin: String? {
        guard url.hasPrefix("https://") else { return nil }
        return RecentPasswordSelection.origin(url)
    }
    private var hasValidQuery: Bool {
        guard let query else { return true }
        return action == "list" && mode == "login" && InlineLoginSearch.isValid(query)
    }
    var isValid: Bool {
        hasValidQuery && version == 1 && UUID(uuidString: id) != nil && UUID(uuidString: document) != nil && tab >= 0 &&
        ["ping", "status", "list", "select", "continue", "commit", "cancel", "icon", "generate", "stage-save", "review-save", "save", "discard-save"].contains(action) &&
        ["login", "code", "new-password", "save"].contains(mode) && url.utf8.count <= 8192 && origin != nil &&
        (token == nil || UUID(uuidString: token!) != nil) &&
        (itemID == nil || UUID(uuidString: itemID!) != nil) &&
        (stage == nil || ["username", "password", "code"].contains(stage!)) &&
        (username == nil || (username!.utf8.count <= 1024 && ["stage-save", "save"].contains(action))) &&
        (password == nil || (action == "stage-save" && !password!.isEmpty && password!.utf8.count <= 4096)) &&
        (!allowUnlock || ["list", "review-save"].contains(action)) && profile.utf8.count <= 80
    }
    var scope: String { profile + ":" + String(tab) }
}

struct SafariFillResponse: Codable, Sendable {
    struct Suggestion: Codable, Sendable {
        let id: String
        let name: String
        let username: String
        let related: Bool
        let recent: Bool
    }
    struct Credential: Codable, Sendable {
        let mode: String
        var username: String? = nil
        var password: String? = nil
        var code: String? = nil
        var expiresAt: Double? = nil
    }
    let id: String
    var status: String
    var message: String? = nil
    var token: String? = nil
    var itemID: String? = nil
    var credential: Credential? = nil
    var suggestions: [Suggestion]? = nil
    /// A login `list` only: every exact-host match, including those that did not fit
    /// in `suggestions`.
    var totalCount: Int? = nil
    var iconData: String? = nil
    var website: String? = nil
    var username: String? = nil
    var canCreate: Bool? = nil
}

enum SafariSessionRevocation {
    static var epoch: String { UserDefaults(suiteName: VaultStorage.group)?.string(forKey: "safariLockEpoch") ?? "" }
    static func revoke() { UserDefaults(suiteName: VaultStorage.group)?.set(UUID().uuidString, forKey: "safariLockEpoch") }
}
