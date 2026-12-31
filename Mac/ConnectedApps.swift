import Foundation
import Observation
import XPC
import VaultCore

enum ConnectedAppCapability: String, Codable, Hashable, Sendable {
    case pickLogin, pickDatabase
    case loginList, loginRelease, otpRelease, databaseList, databaseRelease, trustedBrowserPasskeys
}

/// Only the compiled catalog can grant listing, raw-ID or browser capabilities.
struct ConnectedApp: Identifiable, Codable, Equatable, Sendable {
    enum Kind: String, Codable, Sendable { case app, browser, server }
    enum Tier: String, Codable, Sendable { case standardPicker, scopedMetadata, trustedBrowser, server }
    let id: String
    let displayName: String
    let signingIdentifier: String
    let teamIdentifier: String
    let permittedCapabilities: Set<ConnectedAppCapability>
    enum ExecutionPolicy: String, Codable, Sendable { case regularGUIApp, nativeTool }
    let executionPolicy: ExecutionPolicy
    fileprivate(set) var enabled = false
    fileprivate(set) var authorizationGeneration = UUID()

    fileprivate(set) var allowedCategories = Set(PeerCategory.allCases)
    fileprivate(set) var clientKind: Kind = .browser
    fileprivate(set) var tier: Tier = .trustedBrowser
    fileprivate(set) var accountBinding: VaultBinding?
    fileprivate(set) var pairedAt: Date?

    var paired: Bool { accountBinding != nil }
    /// The compiled Conn entry, the only app whose releases need no **Share once**.
    /// This names the grant. `authorized` proves that a live, enabled caller holds it.
    var isBuiltInConn: Bool { !paired && id == Self.conn.id && tier == .trustedBrowser }
    var signerKey: String { teamIdentifier + "/" + signingIdentifier }
    var historyClient: AccessClient { .paired(id: id, server: clientKind == .server) }

    /// Reject corrupt, stale and overprivileged records before they enter the catalog.
    func validPair(for binding: VaultBinding) -> Bool {
        guard accountBinding == binding, pairedAt != nil, allowedCategories.count == 1,
              permittedCapabilities == [.pickLogin, .pickDatabase],
              executionPolicy == (clientKind == .server ? .nativeTool : .regularGUIApp),
              tier == (clientKind == .server ? .server : .standardPicker) else { return false }
        return ConnectedPairRequest(version: 1, id: id, kind: "pair", mode: "pair",
            signingIdentifier: signingIdentifier, teamIdentifier: teamIdentifier,
            displayName: displayName, clientKind: clientKind).valid
    }

    static let conn = ConnectedApp(id: "dev.hardimpact.conn", displayName: "Conn",
        signingIdentifier: "dev.hardimpact.conn", teamIdentifier: "9SVJ4SYB9B",
        permittedCapabilities: [.loginList, .loginRelease, .otpRelease, .databaseList,
                                .databaseRelease, .trustedBrowserPasskeys], executionPolicy: .regularGUIApp)
    static let registrations = [conn]
    /// Conn's identifier before its rename. Only migrates stored preferences and
    /// history. Never add it to `signingIDs`.
    static let retiredConnID = "com.nckrtl.conn"

    var signingIDs: [String] {
        #if DEBUG
        if id == Self.conn.id { return [signingIdentifier, "dev.hardimpact.conn.dev"] }
        #endif
        return [signingIdentifier]
    }

    static var allowedCategories: AllowedValidationCategories {
        #if DEBUG
        .includingDevelopment
        #else
        .release
        #endif
    }

    func senderID(_ message: XPCReceivedMessage) -> String? {
        if paired {
            guard let category = LightweightPeerAuth.pairingCategory(message, team: teamIdentifier,
                    signingID: signingIdentifier), allowedCategories.contains(category) else { return nil }
            return signingIdentifier
        }
        return signingIDs.first {
            LightweightPeerAuth.verifyXPCMessageSender(message, team: teamIdentifier, signingID: $0,
                                                        allowedCategories: Self.allowedCategories)
        }
    }

    @MainActor func verify(_ token: audit_token_t, signingID: String? = nil) -> AccessRequester.Signer? {
        guard let pid = pid_t(exactly: token.val.5), pid > 1 else { return nil }
        for identifier in signingIDs where signingID == nil || signingID == identifier {
            guard case .success(let identity) = LightweightPeerAuth.verifyPeer(
                auditToken: token, expectedTeam: teamIdentifier, expectedSigningID: identifier,
                allowedCategories: Self.allowedCategories, pairedCategory: paired ? allowedCategories.first : nil) else { continue }
            // Electron in ELECTRON_RUN_AS_NODE mode has the same signature but
            // isn't a fully launched desktop application.
            guard executionPolicy != .regularGUIApp || ChromeNativeHost.isApplicationProcess(pid) else { return nil }
            return .init(teamID: identity.teamIdentifier, signingIdentifier: identity.signingIdentifier)
        }
        return nil
    }

    var capabilityDescription: String {
        if paired { return "Choose one login or database in Vault and approve each share" }
        var details: [String] = []
        if permittedCapabilities.contains(.loginList) { details.append("Matching logins") }
        if permittedCapabilities.contains(.otpRelease) { details.append("one-time codes") }
        if permittedCapabilities.contains(.databaseList) { details.append("databases") }
        if permittedCapabilities.contains(.trustedBrowserPasskeys) { details.append("passkeys") }
        return details.formatted(.list(type: .and))
    }
}

@MainActor @Observable final class ConnectedAppRegistry {
    static let shared: ConnectedAppRegistry = {
        #if DEBUG
        if MacDemo.enabled { return ConnectedAppRegistry() }
        #endif
        return ConnectedAppRegistry(defaults: MacVaultCoordinator.isTestHost ? nil : .standard,
                                    domain: Bundle.main.bundleIdentifier)
    }()
    private let defaults: UserDefaults?
    private static let pairedKey = "connectedApps.paired.v1"
    private var saved: [ConnectedApp]
    private(set) var binding: VaultBinding?
    private(set) var pairingWindow: PairingWindow?
    private(set) var pairingController: ChromeFillController?
    private var pairingTimeout: Task<Void, Never>?
    private var references: [String: [String: String]] = [:]
    let limits: ConnectedAppLimits
    var serviceError: String?
    @ObservationIgnored var history: AccessHistory
    @ObservationIgnored var accessChanged: (() -> Void)?
    private let requests = NSHashTable<ChromeFillController>.weakObjects()
    private(set) var apps: [ConnectedApp]
    private static func key(_ id: String) -> String { "connectedApps.\(id).enabled" }

    init(defaults: UserDefaults? = nil, domain: String? = nil, history: AccessHistory = .shared,
         limits: ConnectedAppLimits = ConnectedAppLimits()) {
        self.limits = limits
        self.history = history
        self.defaults = defaults
        // Ignore command-line and registration-domain defaults, including during migration.
        let stored = domain.flatMap { defaults?.persistentDomain(forName: $0) } ?? [:]
        saved = (stored[Self.pairedKey] as? Data).flatMap {
            try? JSONDecoder().decode([ConnectedApp].self, from: $0)
        } ?? []
        // Newest first: the first stored key decides the migrated opt-in.
        let legacyConnKeys = [Self.key(ConnectedApp.retiredConnID), "connIntegrationEnabled"]
        apps = ConnectedApp.registrations.map { registration in
            var app = registration
            let key = Self.key(app.id)
            app.enabled = stored[key] as? Bool == true
            if app.id == ConnectedApp.conn.id {
                let legacyKeys = legacyConnKeys.filter { stored[$0] != nil }
                if stored[key] == nil, let legacy = legacyKeys.first {
                    app.enabled = stored[legacy] as? Bool == true
                    defaults?.set(app.enabled, forKey: key)
                }
                for legacy in legacyKeys { defaults?.removeObject(forKey: legacy) }
            }
            app.authorizationGeneration = UUID()
            return app
        }
    }

    #if DEBUG
    convenience init(fixture: ConnectedApp) {
        self.init()
        apps = [fixture]
    }
    #endif

    func app(_ id: String) -> ConnectedApp? { apps.first { $0.id == id } }

    func setEnabled(_ enabled: Bool, for id: String) {
        guard let index = apps.firstIndex(where: { $0.id == id }), apps[index].enabled != enabled else { return }
        let old = apps[index]
        references[id] = nil
        apps[index].authorizationGeneration = UUID()
        apps[index].enabled = enabled
        if old.paired {
            savePairs()
            if !enabled { history.record(old.historyClient, operation: .revoke, outcome: .allowed) }
        } else {
            if !enabled, id == ConnectedApp.conn.id {
                history.record(.connectedApp(id: id, signer: nil), operation: .revoke, outcome: .allowed)
            }
            defaults?.set(enabled, forKey: Self.key(id))
        }
        invalidate(id)
    }

    func remove(_ id: String) {
        guard let app = app(id), app.paired else { return }
        references[id] = nil
        apps.removeAll { $0.id == id }
        savePairs()
        history.record(app.historyClient, operation: .removeApp, outcome: .allowed)
        invalidate(id)
    }

    private func invalidate(_ id: String) {
        for request in requests.allObjects where request.connection.app?.id == id {
            request.finish(message: "App access changed.", outcome: .cancelled)
        }
        accessChanged?()
    }

    private func savePairs() {
        let pairs = apps.filter(\.paired)
        if pairs.isEmpty { defaults?.removeObject(forKey: Self.pairedKey) }
        else { defaults?.set(try? JSONEncoder().encode(pairs), forKey: Self.pairedKey) }
    }

    /// Called synchronously on cache replacement, sign-out and remote revocation.
    /// A regular lock retains registrations for the same encrypted account.
    func bind(_ account: VaultBinding?) {
        guard binding != account || !saved.isEmpty else { return }
        let previous = apps.filter(\.paired)
        binding = account
        references.removeAll()
        apps.removeAll { $0.paired }
        if let account {
            for candidate in saved where candidate.validPair(for: account) &&
                !apps.contains(where: { $0.id == candidate.id || $0.signerKey == candidate.signerKey }) {
                apps.append(candidate)
            }
        }
        saved = []
        savePairs()
        for request in requests.allObjects where request.connection.app?.paired == true {
            request.finish()
        }
        if pairingWindow != nil { closePairing() }
        else if !previous.isEmpty || apps.contains(where: \.paired) { accessChanged?() }
    }

    func openPairing(in vault: VaultSession) {
        vault.checkRevocation()
        guard pairingWindow == nil, let session = vault.unlockedSessionID, let binding else { return }
        let window = PairingWindow(deadline: limits.now() + .seconds(60), binding: binding, session: session)
        pairingWindow = window
        pairingTimeout = Task { [weak self, limits] in
            do { try await limits.sleepUntil(window.deadline) } catch { return }
            if !Task.isCancelled, self?.pairingWindow?.id == window.id { self?.closePairing() }
        }
        accessChanged?()
    }

    func accepts(_ window: PairingWindow, in vault: VaultSession) -> Bool {
        pairingWindow?.id == window.id && limits.now() < window.deadline &&
        binding == window.binding && vault.unlockedSessionID == window.session
    }

    func closePairing() {
        guard pairingWindow != nil else { return }
        pairingWindow = nil
        pairingTimeout?.cancel()
        pairingTimeout = nil
        pairingController?.finish()
        pairingController = nil
        accessChanged?()
    }

    func presentPairing(_ request: ChromeFillController) {
        guard pairingController == nil, request.authorized else { request.finish(outcome: .cancelled); return }
        pairingController = request
    }

    func completePairing(_ request: ChromeFillController, approved: Bool) {
        guard pairingController === request else { return }
        pairingController = nil
        guard approved, let app = request.connection.app, let binding, app.validPair(for: binding),
              !apps.contains(where: { $0.signerKey == app.signerKey || $0.id == app.id }) else { return }
        apps.append(app)
        savePairs()
        closePairing()
    }

    // Links exist only in this process and are scoped to one revocable grant.
    func link(_ itemID: String, to app: ConnectedApp) -> String? {
        guard app.clientKind == .server, app.enabled, self.app(app.id) == app else { return nil }
        if let existing = references[app.id]?.first(where: { $0.value == itemID }) { return existing.key }
        let token = UUID().uuidString
        references[app.id, default: [:]][token] = itemID
        return token
    }

    func linkedItem(_ token: String, for app: ConnectedApp) -> String? {
        guard app.enabled, self.app(app.id) == app else { return nil }
        return references[app.id]?[token]
    }

    func register(_ request: ChromeFillController) { requests.add(request) }

    func authorizes(_ connection: AuthenticatedConnection, _ capability: ConnectedAppCapability) -> Bool {
        guard let snapshot = connection.app, let current = app(snapshot.id), current.enabled,
              snapshot == current, (!current.paired || current.accountBinding == binding) else { return false }
        return current.permittedCapabilities.contains(capability) && connection.grantedCapabilities.contains(capability)
    }
}
