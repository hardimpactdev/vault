import Foundation
import VaultCore

/// An in-memory, single-use offer. No credentials or OTP seeds are captured.
/// The user confirms it with Share once, except for built-in Conn.
struct ConnectedAppConfirmation: Equatable {
    let clientID: String
    let generation: UUID
    let connectionID: UUID
    let requestID: String
    let capability: ConnectedAppCapability
    let reviewed: ReviewedItemRef
    let revision: UUID
    let title: String
    let name: String
    let account: String
    let destination: String
}

extension ChromeFillController {
    private func resolveRelease(_ vault: VaultSession) -> (ConnectedAppConfirmation, VaultItem)? {
        guard authorized, let app = connection.app, let capability, let requestID,
              let session = vault.unlockedSessionID else { return nil }

        func offer(_ item: VaultItem, _ field: String, _ account: String, _ destination: String) -> ConnectedAppConfirmation {
            ConnectedAppConfirmation(clientID: app.id, generation: app.authorizationGeneration,
                connectionID: connection.id, requestID: requestID, capability: capability,
                reviewed: ReviewedItemRef(sessionGeneration: session, itemID: item.id, revisionDate: nil), revision: vault.authorizationGeneration,
                title: "Share \(field) with \(app.displayName)?", name: item.name, account: account, destination: destination)
        }

        if let request = loginRequest, request.id == requestID, let field = request.field,
           capability == (field == "otp" ? .otpRelease : .loginRelease),
           let url = request.url.flatMap(URL.init(string:)), let host = url.host(),
           let item = request.matches(in: vault.items).first(where: { $0.id.lowercased() == request.itemID?.lowercased() }) {
            let destination = "https://" + host + (url.port.map { ":\($0)" } ?? "")
            let description: String
            switch field {
            case "otp": description = "a one-time code"
            case "username" where item.username != nil: description = "a username"
            case "password" where item.password != nil: description = "a password"
            default: return nil
            }
            return (offer(item, description, item.username ?? "", destination), item)
        }
        if let request = databaseRequest, request.id == requestID, capability == .databaseRelease,
           request.isValid, request.mode == "database-credential",
           let item = VaultDatabaseRequest.eligible(vault.items).first(where: { $0.id == request.itemID }),
           let db = item.database {
            let via = db.sshHost.map { " via \($0)" } ?? ""
            return (offer(item, "a database password", db.username, "\(db.host):\(db.port)/\(db.database)\(via)"), item)
        }
        return nil
    }

    func offerRelease(_ vault: VaultSession) {
        guard vault.canReleaseCredentials() else { finish(outcome: .cancelled); return }
        guard !finished, confirmation == nil, let (summary, _) = resolveRelease(vault) else {
            finish(message: "This entry is unavailable.", outcome: .denied); return
        }
        confirmation = summary
        observeOffer(in: vault, revision: summary.revision)
        guard connection.app?.isBuiltInConn == true else { showWindow(); return }
        // Built-in Conn skips only the prompt. The offer above still cancels on any
        // change, and confirmRelease resolves it again, also after a wait for the next
        // code. Hide this request's unlock window, so that wait never shows Share once.
        window?.orderOut(nil)
        confirmRelease()
    }

    func confirmRelease() {
        guard !finished, let vault, let pending = confirmation else { return }
        guard reviewed(pending.reviewed.itemID), vault.canReleaseCredentials(),
              let (current, item) = resolveRelease(vault), current == pending else {
            finish(message: "This request changed. Try again in \(source.name).", outcome: .cancelled); return
        }
        if let request = loginRequest, let field = request.field {
            var credential = ChromeFillResponse.Credential(mode: field)
            switch field {
            case "otp":
                guard freshCode(item, vault: vault, into: &credential, retry: { $0.confirmRelease() }) else { return }
            case "username": credential.username = item.username
            case "password": credential.password = item.password
            default: finish(outcome: .denied); return
            }
            finish(response: ChromeFillResponse(id: request.id, status: "ok", itemID: item.id, credential: credential))
        } else if let request = databaseRequest, let connection = item.database {
            let organization = item.organizationID.map { id in vault.organizations.first { $0.id == id }?.name ?? "Shared" }
            finish(response: ChromeFillResponse(id: request.id, status: "ok", itemID: item.id,
                database: ChromeFillResponse.Database(item, connection: connection, includePassword: true, organization: organization),
                sshAgent: connection.sshHost == nil ? nil : try? MacSSHAgent.socketPath()))
        } else { finish(outcome: .denied) }
    }
}
