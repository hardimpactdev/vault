import Foundation

public struct SafariFillRequest: Codable, Sendable {
    var version = 1
    public var id: String
    public var action: String
    var url: String
    var tab: Int
    var document: String
    var mode: String = "login"
    public var allowUnlock = false
    var token: String? = nil
    var itemID: String? = nil
    var stage: String? = nil
    var username: String? = nil
    var password: String? = nil
    /// Narrows the exact-host logins of `list`.
    var query: String? = nil
    /// The login field a `list` is for. `password` narrows it to the step-1 username.
    var field: String? = nil
    /// Lists every exact-host login despite a step-1 username.
    var showAll: Bool? = nil
    /// When the user submitted the username of `remember-username`, in milliseconds since 1970.
    var time: Double? = nil
    // Set by the native handler from SFExtensionProfileKey, never JavaScript.
    public var profile: String = "default"

    var origin: String? {
        guard url.hasPrefix("https://") else { return nil }
        return RecentPasswordSelection.origin(url)
    }
    private var hasValidQuery: Bool {
        guard let query else { return true }
        return action == "list" && mode == "login" && InlineLoginSearch.isValid(query)
    }
    private var hasValidField: Bool {
        guard field != nil || showAll != nil else { return true }
        return action == "list" && mode == "login" && (field == nil || ["username", "password"].contains(field!))
    }
    /// `remember-username` without a username forgets the one this tab submitted.
    private var hasValidUsername: Bool {
        if action == "remember-username" {
            return mode == "login" && InlineLoginSearch.isValid(username ?? "") && (username == nil) == (time == nil)
        }
        guard time == nil else { return false }
        guard let username else { return true }
        return username.utf8.count <= 1024 && ["stage-save", "save"].contains(action)
    }
    public var isValid: Bool {
        hasValidQuery && hasValidField && hasValidUsername && version == 1 && UUID(uuidString: id) != nil && UUID(uuidString: document) != nil && tab >= 0 &&
        ["ping", "status", "list", "select", "continue", "commit", "cancel", "icon", "generate", "stage-save", "review-save", "save", "discard-save", "remember-username"].contains(action) &&
        ["login", "code", "new-password", "save"].contains(mode) && url.utf8.count <= 8192 && origin != nil &&
        (token == nil || UUID(uuidString: token!) != nil) &&
        (itemID == nil || UUID(uuidString: itemID!) != nil) &&
        (stage == nil || ["username", "password", "code"].contains(stage!)) &&
        (password == nil || (action == "stage-save" && !password!.isEmpty && password!.utf8.count <= 4096)) &&
        (!allowUnlock || ["list", "review-save"].contains(action)) && profile.utf8.count <= 80
    }
    /// Whether the Mac app is started for this request. A submitted step-1 username lives only
    /// in the app's memory; without the app there is none to forget.
    public var startsApp: Bool { allowUnlock || action == "ping" || (action == "remember-username" && username != nil) }
    var scope: String { profile + ":" + String(tab) }
}

public struct SafariFillResponse: Codable, Sendable {
    public struct Suggestion: Codable, Sendable {
        let id: String
        let name: String
        let username: String
        let related: Bool
        let recent: Bool
    }
    public struct Credential: Codable, Sendable {
        public let mode: String
        var username: String? = nil
        var password: String? = nil
        var code: String? = nil
        var expiresAt: Double? = nil
    }
    public let id: String
    public var status: String
    var message: String? = nil
    var token: String? = nil
    public var itemID: String? = nil
    public var credential: Credential? = nil
    public var suggestions: [Suggestion]? = nil
    /// A login `list` only: every exact-host match, including those that did not fit
    /// in `suggestions`.
    var totalCount: Int? = nil
    /// A password `list` only: `suggestions` holds just the step-1 username's logins, and
    /// `totalCount` counts every exact-host login.
    var narrowed: Bool? = nil
    public var iconData: String? = nil
    var website: String? = nil
    public var username: String? = nil
    var canCreate: Bool? = nil

    public init(id: String, status: String, message: String? = nil, token: String? = nil, itemID: String? = nil,
                credential: Credential? = nil, suggestions: [Suggestion]? = nil, totalCount: Int? = nil, narrowed: Bool? = nil,
                iconData: String? = nil, website: String? = nil, username: String? = nil, canCreate: Bool? = nil) {
        self.id = id; self.status = status; self.message = message; self.token = token; self.itemID = itemID
        self.credential = credential; self.suggestions = suggestions; self.totalCount = totalCount; self.narrowed = narrowed
        self.iconData = iconData; self.website = website; self.username = username; self.canCreate = canCreate
    }
}

enum SafariSessionRevocation {
    static var epoch: String { UserDefaults(suiteName: VaultStorage.group)?.string(forKey: "safariLockEpoch") ?? "" }
    static func revoke() { UserDefaults(suiteName: VaultStorage.group)?.set(UUID().uuidString, forKey: "safariLockEpoch") }
}
