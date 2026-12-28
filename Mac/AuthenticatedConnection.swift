import AppKit
import Darwin
import VaultCore

/// Only the transport authenticator selects an identity. A frame cannot supply or
/// change it, including on Chrome's selection and panel-confirmation frames.
struct AuthenticatedConnection: Sendable {
    enum VerifiedIdentity: Sendable {
        case bundledChromeHelper, chromeRelay
        case vaultRelay(ConnectedApp, AccessRequester.Signer)
        case xpc(ConnectedApp, AccessRequester.Signer)
    }
    enum TransportRole: Sendable { case chromeExtension, connectedApp(ConnectedApp) }
    enum AllowedProtocol: Sendable { case chromeBrowser, externalApp }

    let id = UUID()
    let verifiedIdentity: VerifiedIdentity

    var transportRole: TransportRole {
        switch verifiedIdentity {
        case .bundledChromeHelper, .chromeRelay: .chromeExtension
        case .vaultRelay(let app, _), .xpc(let app, _): .connectedApp(app)
        }
    }
    var allowedProtocol: AllowedProtocol {
        switch transportRole {
        case .chromeExtension: .chromeBrowser
        case .connectedApp: .externalApp
        }
    }
    var app: ConnectedApp? {
        guard case .connectedApp(let app) = transportRole else { return nil }
        return app
    }
    let grantedCapabilities: Set<ConnectedAppCapability>

    init(verifiedIdentity: VerifiedIdentity, restrictingTo subset: Set<ConnectedAppCapability>? = nil) {
        self.verifiedIdentity = verifiedIdentity
        switch verifiedIdentity {
        case .vaultRelay(let app, _) where app.enabled, .xpc(let app, _) where app.enabled:
            let maximum = app.permittedCapabilities
            grantedCapabilities = subset.map { maximum.intersection($0) } ?? maximum
        default: grantedCapabilities = []
        }
    }

    var client: AccessClient {
        switch verifiedIdentity {
        case .bundledChromeHelper, .chromeRelay: .chrome
        case .vaultRelay(let app, let signer), .xpc(let app, let signer):
            app.paired ? app.historyClient : .connectedApp(id: app.id, signer: signer)
        }
    }

    // The exact Vault executable sends its own parent audit token over
    // the private socket. Check the live code against the compiled catalog
    // again here. Never infer identity from a PID, a label or client JSON.
    @MainActor static func authenticateRelay(_ audit: Data, fd: Int32, apps: [ConnectedApp]) -> Self? {
        guard audit.count == MemoryLayout<audit_token_t>.size,
              let token = VaultLocalSocket.peerAudit(fd), let relay = pid_t(exactly: token.val.5) else { return nil }
        let parentToken = audit.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
        guard let parent = pid_t(exactly: parentToken.val.5), parent > 1, ProcessTable.info(relay)?.parent == parent else { return nil }
        if ChromeNativeHost.trustedParent(audit, client: .chrome) {
            return Self(verifiedIdentity: .chromeRelay)
        }
        for app in apps where !app.paired {
            guard let signer = app.verify(parentToken) else { continue }
            guard ProcessTable.info(relay)?.parent == parent, ChromeNativeHost.processAudit(parent) == audit else { return nil }
            return Self(verifiedIdentity: .vaultRelay(app, signer))
        }
        return nil
    }

    enum Request {
        case pair(PairingWindow, String)
        case pick(ConnectedPickRequest)
        case unauthorized(String)
        case browser(ChromeFillRequest)
        case login(VaultLoginRequest)
        case database(VaultDatabaseRequest)
        case passkey(VaultPasskeyRequest)
    }

    func decode(_ payload: inout Data) throws -> Request {
        defer { payload.resetBytes(in: payload.indices) }
        let decoder = JSONDecoder()
        let envelope = try decoder.decode(VaultBridgeKind.self, from: payload)
        // A paired client cannot reach the legacy ID, metadata or WebAuthn
        // decoders, even if a future request happens to share a discriminator.
        if let app, app.paired {
            struct Header: Decodable { let version: Int; let id: String }
            let header = try decoder.decode(Header.self, from: payload)
            guard case .xpc = verifiedIdentity, header.version == 1, UUID(uuidString: header.id) != nil
            else { throw VaultLocalSocket.Failure.untrusted }
            guard let request = try? ConnectedPickRequest.decode(payload, app: app) else {
                return .unauthorized(header.id)
            }
            return .pick(request)
        }
        switch (allowedProtocol, envelope.kind) {
        case (.chromeBrowser, nil):
            let request = try decoder.decode(ChromeFillRequest.self, from: payload)
            guard request.isValid else { throw VaultLocalSocket.Failure.untrusted }
            return .browser(request)
        case (.externalApp, "login"):
            let request = try decoder.decode(VaultLoginRequest.self, from: payload)
            guard request.isValid else { throw VaultLocalSocket.Failure.untrusted }
            return .login(request)
        case (.externalApp, VaultDatabaseRequest.kind):
            let request = try decoder.decode(VaultDatabaseRequest.self, from: payload)
            guard request.isValid else { throw VaultLocalSocket.Failure.untrusted }
            return .database(request)
        case (.externalApp, VaultPasskeyRequest.kind):
            let request = try decoder.decode(VaultPasskeyRequest.self, from: payload)
            guard request.hasValidEnvelope else { throw VaultLocalSocket.Failure.untrusted }
            return .passkey(request)
        default: throw VaultLocalSocket.Failure.untrusted
        }
    }
}

enum PasskeyCeremonyPolicy: Equatable {
    case chromeExtension
    case trustedBrowserApp(ConnectedApp)

    var standalone: Bool {
        if case .trustedBrowserApp = self { return true }
        return false
    }
    var requiresDocumentConfirmation: Bool { self == .chromeExtension }
    func requiresVerification(for web: BrowserPasskeyRequest) -> Bool {
        standalone || web.verification == .required
    }
}

#if DEBUG
extension AuthenticatedConnection {
    static var demoApp: Self {
        .init(verifiedIdentity: .vaultRelay(.conn, .init(teamID: ConnectedApp.conn.teamIdentifier,
                                                         signingIdentifier: ConnectedApp.conn.signingIdentifier)))
    }
}
#endif
