import Foundation
import BitwardenSdk

struct ChromeFillRequest: Codable, Sendable {
    let version: Int
    let id: String
    let url: String
    let mode: String
    let recentItemID: String?
    let choose: Bool
    var selectedItemID: String? = nil
    var allowUnlock: Bool? = nil
    var passkeyOptions: String? = nil
    var save: ChromePasswordSave? = nil
    var panel: ChromePanelState? = nil
    var focusPanel: Bool? = nil
    var confirmation: String? = nil
    /// Narrows the exact-host logins of `list-login`, or of the open list with `filter`.
    var query: String? = nil
    /// The login field a `list-login` or `filter` is for: `username` or `password`.
    var field: String? = nil
    /// For a password field: the username the user typed and submitted on step 1.
    var usernameHint: String? = nil
    /// For a password field: list every exact-host login, whatever step 1 was.
    var showAll: Bool? = nil

    var fillMode: String { mode.contains("code") ? "code" : mode.contains("card") ? "card" : "login" }
    var isList: Bool { ["list-login", "list-code", "list-card"].contains(mode) }

    var isValid: Bool {
        guard version == 1, UUID(uuidString: id) != nil,
              ["login", "code", "card", "automatic-code", "automatic-login", "ping", "status", "list-login", "list-code", "list-card", "filter", "select", "passkey-create", "passkey-get", "save-password", "panel-state", "panel-confirm"].contains(mode), url.utf8.count <= 8192,
              let parts = URLComponents(string: url), parts.scheme == "https",
              let host = parts.host, !host.isEmpty, parts.user == nil, parts.password == nil,
              parts.url != nil else { return false }
        if fillMode == "card", recipient == nil { return false }
        if let query, !["list-login", "filter"].contains(mode) || !InlineLoginSearch.isValid(query) { return false }
        guard hasValidStep else { return false }
        if let panel, !panel.isValid { return false }
        if mode == "panel-state" { return panel != nil && confirmation == nil }
        if mode == "panel-confirm" { return confirmation.flatMap(UUID.init(uuidString:)) != nil && panel != nil }
        guard confirmation == nil else { return false }
        guard recentItemID == nil || UUID(uuidString: recentItemID!) != nil else { return false }
        if ["automatic-code", "automatic-login"].contains(mode), recentItemID == nil { return false }
        // A passkey sign-in exists only with Vault's native panel; nothing signs without it.
        if mode == "passkey-get", panel == nil { return false }
        if mode.hasPrefix("passkey-") {
            guard let passkeyOptions, (try? BrowserPasskeyRequest(url: url, json: passkeyOptions, creating: mode == "passkey-create")) != nil else { return false }
        } else if passkeyOptions != nil { return false }
        if mode == "save-password" { guard let save, (try? save.request(url).website) != nil else { return false } }
        else if save != nil { return false }
        return mode == "select" ? selectedItemID.flatMap(UUID.init(uuidString:)) != nil : selectedItemID == nil
    }
    /// Only a password picker has a step 1, and it has no text to search for.
    private var hasValidStep: Bool {
        guard field != nil || usernameHint != nil || showAll != nil else { return true }
        guard ["list-login", "filter"].contains(mode), let field else { return false }
        if field == "username" { return usernameHint == nil && showAll == nil }
        return field == "password" && query == nil && InlineLoginSearch.isValid(usernameHint ?? "")
    }
    func acceptsSelection(_ selection: ChromeFillRequest, offeredIDs: Set<String>) -> Bool {
        isList && selection.isValid && selection.mode == "select" &&
        selection.id == id && selection.url == url &&
        selection.selectedItemID.map(offeredIDs.contains) == true
    }
    /// A filter only narrows the login list this request opened. It never starts one.
    func acceptsFilter(_ filter: ChromeFillRequest) -> Bool {
        mode == "list-login" && filter.isValid && filter.mode == "filter" && filter.id == id && filter.url == url &&
        (filter.field == field || (filter.field == nil && field == "username"))
    }
    /// The open list as `filter` changes it. Step 1 stays what the list was opened with.
    func filtered(by filter: ChromeFillRequest) -> ChromeFillRequest {
        var list = self
        list.query = filter.query; list.showAll = filter.showAll
        list.usernameHint = filter.usernameHint ?? usernameHint
        return list
    }
    /// The logins of the step-1 account among `exact`, or nil to list all of them. A login
    /// Vault filled on step 1 decides before a typed username; the extension sends only one.
    func narrowed(_ exact: [VaultItem]) -> [VaultItem]? {
        guard mode == "list-login", field == "password", showAll != true else { return nil }
        let picked = recentItemID.flatMap { id in exact.first { $0.id == id }?.username }
        return InlineLoginSearch.narrow(exact, to: picked ?? usernameHint)
    }
    var host: String { URLComponents(string: url)?.host ?? "Website" }

    /// Derive consent from the same HTTPS URL used for delivery, never a caller's label.
    var recipient: String? {
        guard let parts = URLComponents(string: url), parts.scheme == "https",
              parts.user == nil, parts.password == nil, let host = parts.url?.host(),
              !host.isEmpty else { return nil }
        guard let port = parts.port, port != 443 else { return host.lowercased() }
        guard (1...65535).contains(port) else { return nil }
        return "\(host.lowercased()):\(port)"
    }

    var cardTitle: String? {
        guard fillMode == "card", let recipient else { return nil }
        return "Fill card on \(recipient)"
    }

    func groups(in items: [VaultItem]) -> LoginMatchGroups {
        if fillMode == "card" { return LoginMatchGroups(cards: items) }
        return LoginMatchGroups(items: items.filter {
            $0.isLogin && $0.canViewSecrets && !$0.requiresMasterPassword &&
            (mode != "automatic-login" || !($0.password ?? "").isEmpty) &&
            (fillMode == "code" ? !($0.totp ?? "").isEmpty : ($0.password != nil || $0.username != nil))
        }, services: [url], preferredID: recentItemID)
    }

    // A browser hint is only a ranking hint. Recheck matching after fresh unlock.
    // Related subdomains require selection, unless this exact tab/origin just
    // used the item (the extension binds its in-memory hint to that context).
    func automaticItem(in items: [VaultItem]) -> VaultItem? {
        // A card is always chosen: no website or recent hint identifies it.
        guard !choose, !isList, fillMode != "card" else { return nil }
        let groups = groups(in: items)
        if let recentItemID, let recent = (groups.exact + groups.related).first(where: { $0.id == recentItemID }) { return recent }
        if ["automatic-code", "automatic-login"].contains(mode) { return nil }
        return groups.exact.count == 1 && groups.related.isEmpty ? groups.exact.first : nil
    }
}

// Only authenticated connected apps can request databases, over XPC or the Vault relay.
struct VaultDatabaseRequest: Codable, Sendable {
    static let kind = "database"
    static let modes = ["ping", "status", "list-database", "database-credential"]
    let version: Int
    let id: String
    let kind: String
    let mode: String
    var itemID: String? = nil
    var allowUnlock: Bool? = nil

    var isValid: Bool {
        guard version == 1, UUID(uuidString: id) != nil, kind == Self.kind, Self.modes.contains(mode) else { return false }
        return mode == "database-credential" ? itemID.flatMap(UUID.init(uuidString:)) != nil : itemID == nil
    }

    /// Database items Conn may use: viewable, without a master-password reprompt.
    static func eligible(_ items: [VaultItem]) -> [VaultItem] {
        items.filter { $0.database != nil && $0.canViewSecrets && !$0.requiresMasterPassword }
    }
}

/// Conn lists metadata or reads one selected field for an exact HTTPS site.
struct VaultLoginRequest: Codable, Sendable {
    let version: Int
    let id: String
    let kind: String
    let mode: String
    var url: String? = nil
    var itemID: String? = nil
    var field: String? = nil
    var allowUnlock: Bool? = nil

    var isValid: Bool {
        guard version == 1, UUID(uuidString: id) != nil, kind == "login" else { return false }
        if mode == "status" { return url == nil && itemID == nil && field == nil }
        guard let url, ChromeFillRequest(version: 1, id: id, url: url, mode: "list-login", recentItemID: nil, choose: false).isValid else { return false }
        if mode == "list-login" { return itemID == nil && field == nil }
        return mode == "login-credential" && itemID.flatMap(UUID.init(uuidString:)) != nil &&
            ["username", "password", "otp"].contains(field ?? "")
    }

    func matches(in items: [VaultItem]) -> [VaultItem] {
        guard isValid, let url else { return [] }
        let request = ChromeFillRequest(version: 1, id: id, url: url,
            mode: field == "otp" ? "list-code" : "list-login", recentItemID: nil, choose: false)
        guard let target = URLComponents(string: url) else { return [] }
        return request.groups(in: items).exact.filter { item in
            item.uris.contains { uri in
                guard uri.match != .never, uri.match != .regularExpression, uri.match != .startsWith,
                      let address = uri.uri, let saved = URLComponents(string: address),
                      saved.scheme?.lowercased() == "https", saved.user == nil, saved.password == nil,
                      saved.host?.lowercased() == target.host?.lowercased(),
                      (saved.port ?? 443) == (target.port ?? 443) else { return false }
                return uri.match != .exact || address == url
            }
        }
    }
}

/// Where Conn's browser content sits on screen, so Vault can open its passkey panel at the
/// content's top-right corner. It is **placement only**: it never reaches a security
/// decision, the origin, the user check or the reply.
///
/// The rect is in AppKit's global screen coordinates, in points: the origin is the
/// bottom-left corner of the primary display, `y` grows upward, and `(x, y)` is the rect's
/// bottom-left corner. This is `NSWindow.frame`'s space. Secondary displays have negative
/// or larger values. Retina scale does not apply: these are points, not pixels.
struct VaultPasskeyAnchor: Decodable, Equatable, Sendable {
    let x: Double
    let y: Double
    let width: Double
    let height: Double
    /// No real display comes near this. It only keeps a hostile number out of the arithmetic.
    static let limit = 100_000.0

    private enum Key: String, CodingKey, CaseIterable { case x, y, width, height }
    private struct AnyKey: CodingKey {
        var stringValue: String; var intValue: Int? { nil }
        init?(stringValue: String) { self.stringValue = stringValue }
        init?(intValue: Int) { nil }
    }

    init(x: Double, y: Double, width: Double, height: Double) {
        self.x = x; self.y = y; self.width = width; self.height = height
    }

    init(from decoder: Decoder) throws {
        let all = try decoder.container(keyedBy: AnyKey.self)
        let known = Set(Key.allCases.map(\.rawValue))
        guard all.allKeys.allSatisfy({ known.contains($0.stringValue) }) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Unknown field."))
        }
        let container = try decoder.container(keyedBy: Key.self)
        x = try container.decode(Double.self, forKey: .x)
        y = try container.decode(Double.self, forKey: .y)
        width = try container.decode(Double.self, forKey: .width)
        height = try container.decode(Double.self, forKey: .height)
    }

    /// Finite numbers, a positive size, nothing absurd.
    var isValid: Bool {
        [x, y, width, height].allSatisfy { $0.isFinite && abs($0) <= Self.limit } && width > 0 && height > 0
    }

    var rect: NSRect { NSRect(x: x, y: y, width: width, height: height) }
}

/// Conn's browser asks Vault to sign in with, or create, a passkey. Only the Conn relay
/// accepts this kind; the Chrome relay refuses it.
///
/// Conn takes `url` from the browser engine's top frame, not from page script. Vault
/// still derives the origin from `url` alone: nothing in `options` can name an origin.
/// The request is strict: a field this struct does not list is refused. The optional
/// `anchor` is the one exception to strictness inside: a malformed anchor is dropped, and
/// the panel opens where it always did.
struct VaultPasskeyRequest: Decodable, Sendable {
    static let kind = "passkey"
    static let modes = ["passkey-create", "passkey-get"]
    static let maxURLBytes = 8192
    static let maxOptionsBytes = 12_000
    let version: Int
    let id: String
    let kind: String
    let mode: String
    let url: String
    let options: String
    /// Placement only. Nil when absent or not valid (`VaultPasskeyAnchor.isValid`).
    let anchor: VaultPasskeyAnchor?

    private enum Key: String, CodingKey, CaseIterable { case version, id, kind, mode, url, options, anchor }
    private struct AnyKey: CodingKey {
        var stringValue: String; var intValue: Int? { nil }
        init?(stringValue: String) { self.stringValue = stringValue }
        init?(intValue: Int) { nil }
    }

    init(from decoder: Decoder) throws {
        // Swift ignores unknown keys by default. A request with one is refused instead.
        let all = try decoder.container(keyedBy: AnyKey.self)
        let known = Set(Key.allCases.map(\.rawValue))
        guard all.allKeys.allSatisfy({ known.contains($0.stringValue) }) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Unknown field."))
        }
        let container = try decoder.container(keyedBy: Key.self)
        version = try container.decode(Int.self, forKey: .version)
        id = try container.decode(String.self, forKey: .id)
        kind = try container.decode(String.self, forKey: .kind)
        mode = try container.decode(String.self, forKey: .mode)
        url = try container.decode(String.self, forKey: .url)
        options = try container.decode(String.self, forKey: .options)
        // A wrong type, an unknown inner field or a bad number never fails the request.
        let decoded = (try? container.decodeIfPresent(VaultPasskeyAnchor.self, forKey: .anchor)) ?? nil
        anchor = decoded?.isValid == true ? decoded : nil
    }

    init(id: String = UUID().uuidString, mode: String, url: String, options: String, anchor: VaultPasskeyAnchor? = nil) {
        version = 1; self.id = id; kind = Self.kind; self.mode = mode; self.url = url; self.options = options
        self.anchor = anchor?.isValid == true ? anchor : nil
    }

    var creating: Bool { mode == "passkey-create" }

    /// The request is shaped right. The relay checks this much before it connects.
    var hasValidEnvelope: Bool {
        version == 1 && UUID(uuidString: id) != nil && kind == Self.kind && Self.modes.contains(mode) &&
            url.utf8.count <= Self.maxURLBytes && options.utf8.count <= Self.maxOptionsBytes
    }

    /// The web request, or the WebAuthn error name to answer with. The HTTPS page, the RP ID
    /// rules (the URL's host or a registrable parent, never a public suffix), the size limits,
    /// the supported options and the origin all come from `BrowserPasskeyRequest`, as in Chrome.
    func web() -> Result<BrowserPasskeyRequest, BrowserPasskeyRequest.Rejection> {
        guard hasValidEnvelope else { return .failure(.unsupported) }
        do { return .success(try BrowserPasskeyRequest(url: url, json: options, creating: creating)) }
        catch let rejection as BrowserPasskeyRequest.Rejection { return .failure(rejection) }
        catch { return .failure(.unsupported) }
    }

    var isValid: Bool { if case .success = web() { true } else { false } }

    /// The request in the shape the shared passkey ceremony works on. It has no browser
    /// tab: Vault's own panel stands in for it (`panel` stays nil).
    var ceremony: ChromeFillRequest {
        ChromeFillRequest(version: 1, id: id, url: url, mode: mode, recentItemID: nil, choose: false,
                          allowUnlock: true, passkeyOptions: options)
    }
}

/// Reads only the request kind, so the bridge can route a frame before decoding it fully.
struct VaultBridgeKind: Decodable {
    let kind: String?
    let mode: String?
    private enum Key: CodingKey { case kind, mode }
    init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: Key.self)
        // Chrome omits the discriminator. An explicit null is not an omission.
        kind = fields.contains(.kind) ? try fields.decode(String.self, forKey: .kind) : nil
        mode = try fields.decodeIfPresent(String.self, forKey: .mode)
    }
}

struct ChromePasswordSave: Codable, Sendable {
    let username: String
    let password: String
    func request(_ url: String) -> PasswordSaveRequest { PasswordSaveRequest(service: url, username: username, password: password) }
}

struct ChromeFillResponse: Codable, Sendable {
    struct Suggestion: Codable, Sendable {
        let id: String
        let name: String
        let username: String
        let related: Bool
        let recent: Bool
        /// Conn's `list-login` only: a base64 PNG of the site's icon, at most 40 px and 6,000 bytes.
        /// Absent when Vault has none. Chrome streams icons in separate `icon` messages instead.
        var icon: String? = nil
    }
    struct Database: Codable, Sendable {
        let id: String
        let name: String
        let driver: String
        let host: String
        let port: Int
        let database: String
        let username: String
        let tls: String
        var password: String? = nil
        var sshHost: String? = nil
        var sshPort: Int? = nil
        var sshUser: String? = nil
        /// The organization's name, or nil for an entry in the personal vault.
        var organization: String? = nil

        /// The listing omits the password; only `database-credential` returns it.
        init(_ item: VaultItem, connection: DatabaseConnection, includePassword: Bool, organization: String? = nil) {
            id = item.id; name = String(decoding: item.name.utf8.prefix(120), as: UTF8.self)
            driver = connection.driver; host = connection.host; port = Int(connection.port)
            database = connection.database; username = connection.username; tls = connection.tls
            password = includePassword ? connection.password : nil
            sshHost = connection.sshHost; sshPort = connection.sshPort.map(Int.init); sshUser = connection.sshUser
            self.organization = organization
        }
    }
    struct Credential: Codable, Sendable {
        let mode: String
        var username: String? = nil
        var password: String? = nil
        var code: String? = nil
        var expiresAt: Double? = nil
        var cardholderName: String? = nil
        var number: String? = nil
        var expMonth: String? = nil
        var expYear: String? = nil
        var securityCode: String? = nil
        var brand: String? = nil

        init(mode: String, username: String? = nil, password: String? = nil, code: String? = nil, expiresAt: Double? = nil) {
            self.mode = mode; self.username = username; self.password = password; self.code = code; self.expiresAt = expiresAt
        }
        init(card: CardView) {
            mode = "card"; cardholderName = card.cardholderName; number = CardFill.digits(card.number)
            expMonth = card.expMonth; expYear = card.expYear; securityCode = card.code; brand = card.brand
        }
    }
    let id: String
    let status: String
    var message: String? = nil
    var itemID: String? = nil
    var credential: Credential? = nil
    var suggestions: [Suggestion]? = nil
    /// Chrome's `list-login` and `filter` only: every exact-host match, including those
    /// that did not fit in `suggestions`.
    /// In a narrowed list: every exact-host login, so the count behind Show all.
    var totalCount: Int? = nil
    /// Lists for a password field only: whether other exact-host logins were left out
    /// because step 1 named another account.
    var narrowed: Bool? = nil
    var iconItemID: String? = nil
    var iconData: String? = nil
    var passkey: String? = nil
    /// A Conn passkey request that did not finish: the WebAuthn error name
    /// (`NotAllowedError`, `InvalidStateError`, `NotSupportedError`, `SecurityError`, `AbortError`).
    var error: String? = nil
    var confirmation: String? = nil
    var databases: [Database]? = nil
    var database: Database? = nil
    /// Vault's SSH agent socket, for entries that connect over SSH.
    var sshAgent: String? = nil
    var pickedDatabase: ConnectedDatabaseFields? = nil
    var clientItemRef: String? = nil
}

