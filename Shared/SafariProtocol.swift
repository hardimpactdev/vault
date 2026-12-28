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
    /// The login field a `list` is for: `username` or `password`.
    var field: String? = nil
    /// For a password field: list every exact-host login, whatever step 1 was.
    var showAll: Bool? = nil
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
    /// Only a password picker has a step 1, and it has no text to search for.
    private var hasValidStep: Bool {
        guard field != nil || showAll != nil else { return true }
        guard action == "list", mode == "login" else { return false }
        return field == "username" ? showAll == nil : field == "password" && query == nil
    }
    private var hasValidUsername: Bool {
        guard let username else { return true }
        // A typed step-1 username has the limit of a search, a saved one that of a login.
        if action == "remember-username" { return mode == "login" && InlineLoginSearch.isValid(username) }
        return username.utf8.count <= 1024 && ["stage-save", "save"].contains(action)
    }
    var isValid: Bool {
        hasValidQuery && hasValidStep && hasValidUsername && version == 1 && UUID(uuidString: id) != nil && UUID(uuidString: document) != nil && tab >= 0 &&
        ["ping", "status", "list", "select", "continue", "commit", "cancel", "icon", "generate", "stage-save", "review-save", "save", "discard-save", "remember-username"].contains(action) &&
        ["login", "code", "new-password", "save"].contains(mode) && url.utf8.count <= 8192 && origin != nil &&
        (token == nil || UUID(uuidString: token!) != nil) &&
        (itemID == nil || UUID(uuidString: itemID!) != nil) &&
        (stage == nil || ["username", "password", "code"].contains(stage!)) &&
        (password == nil || (action == "stage-save" && !password!.isEmpty && password!.utf8.count <= 4096)) &&
        (!allowUnlock || ["list", "review-save"].contains(action)) && profile.utf8.count <= 80
    }
    /// Only these start a Vault app that is not running, in the background and without an
    /// unlock. A typed step-1 username has to be in memory before the first unlock asks for it.
    var startsVault: Bool {
        allowUnlock || action == "ping" || (action == "remember-username" && username?.contains { !$0.isWhitespace } == true)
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
    /// in `suggestions`. In a narrowed list: every exact-host login.
    var totalCount: Int? = nil
    /// Lists for a password field only: whether other exact-host logins were left out
    /// because step 1 named another account.
    var narrowed: Bool? = nil
    var iconData: String? = nil
    var website: String? = nil
    var username: String? = nil
    var canCreate: Bool? = nil
}

enum SafariSessionRevocation {
    static var epoch: String { UserDefaults(suiteName: VaultStorage.group)?.string(forKey: "safariLockEpoch") ?? "" }
    static func revoke() { UserDefaults(suiteName: VaultStorage.group)?.set(UUID().uuidString, forKey: "safariLockEpoch") }
}
