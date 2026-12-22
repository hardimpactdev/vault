import AppKit
import ImageIO
import UniformTypeIdentifiers

extension ChromeFillController {
    func fill(_ item: VaultItem, userInitiated: Bool = true) {
        guard connection.allowedProtocol == .chromeBrowser, !finished, let request, let vault else { return }
        guard vault.canReleaseCredentials(),
              reviewed(item.id),
              let current = vault.items.first(where: { $0.id == item.id }),
              current.deletedAt == nil, current.canViewSecrets, !current.requiresMasterPassword else {
            finish(outcome: .cancelled); return
        }
        if request.fillMode == "card" {
            guard request.recipient != nil, CardFill.eligible([current]).count == 1, let card = current.card else { return }
            releaseOperation = .card
            noteActivity()
            finish(response: ChromeFillResponse(id: request.id, status: "ok", itemID: current.id, credential: .init(card: card)))
            return
        }
        guard current.isLogin, DomainMatcher.matches(current, services: [request.url]) else { return }
        if userInitiated { noteActivity() }
        var credential = ChromeFillResponse.Credential(mode: request.fillMode)
        if request.fillMode == "code" {
            guard freshCode(current, vault: vault, into: &credential, retry: {
                $0.fill(current, userInitiated: userInitiated)
            }) else { return }
        } else {
            credential.username = current.username; credential.password = current.password
        }
        releaseOperation = request.fillMode == "code" ? .otp : .login
        finish(response: ChromeFillResponse(id: request.id, status: "ok", itemID: current.id, credential: credential))
    }

    /// Re-enter the original release path after rollover, including all of its
    /// identity, item, recipient and permission checks.
    func freshCode(_ item: VaultItem, vault: VaultSession, into credential: inout ChromeFillResponse.Credential,
                   retry: @escaping @MainActor (ChromeFillController) -> Void) -> Bool {
        let now = Date.now
        guard let code = try? vault.verificationCode(itemID: item.id, at: now), code.period > 0 else {
            finish(message: "This entry has no usable verification code.", outcome: .failed)
            return false
        }
        let period = Double(code.period)
        let expiry = (floor(now.timeIntervalSince1970 / period) + 1) * period
        let remaining = expiry - Date.now.timeIntervalSince1970
        guard remaining >= 3 else {
            message = "Waiting for the next code…"
            if operationTask == nil {
                operationTask = Task { [weak self] in
                    try? await Task.sleep(for: .seconds(max(0, remaining) + 0.1))
                    guard let self, !Task.isCancelled, !finished else { return }
                    operationTask = nil
                    retry(self)
                }
            }
            return false
        }
        credential.code = code.code
        credential.expiresAt = expiry * 1000
        return true
    }

    // Use the same Vaultwarden icon endpoint and domain choice as the app's entry icons.
    // Stream bounded PNG thumbnails after the rows, so icons never delay filling.
    func loadIcons(_ items: [VaultItem], requestID: String) {
        guard let server = vault?.cache?.server else { return }
        iconTask?.cancel()
        iconTask = Task { [weak self] in
            guard let api = try? VaultAPI(server: server) else { return }
            defer { api.close() }
            for item in items {
                guard !Task.isCancelled, let self, !self.finished, self.vault?.isUnlocked == true else { return }
                guard self.reviewed(item.id), self.vault?.checkExternalStatus() == true, let host = WebsiteIconDomain.host(for: item) else { continue }
                do {
                    let data = try await api.websiteIcon(host: host)
                    try Task.checkCancellation()
                    guard !self.finished, self.vault?.isUnlocked == true,
                          let source = CGImageSourceCreateWithData(data as CFData, nil),
                          let image = CGImageSourceCreateThumbnailAtIndex(source, 0, [
                            kCGImageSourceCreateThumbnailFromImageAlways: true,
                            kCGImageSourceCreateThumbnailWithTransform: true,
                            kCGImageSourceThumbnailMaxPixelSize: 40
                          ] as CFDictionary) else { continue }
                    let png = NSMutableData()
                    guard let destination = CGImageDestinationCreateWithData(png, UTType.png.identifier as CFString, 1, nil) else { continue }
                    CGImageDestinationAddImage(destination, image, nil)
                    guard CGImageDestinationFinalize(destination), png.length <= 12_000 else { continue }
                    guard self.write(ChromeFillResponse(id: requestID, status: "icon", iconItemID: item.id,
                        iconData: (png as Data).base64EncodedString())) else { return }
                } catch { /* Missing icons keep the local fallback. */ }
            }
        }
    }
}
