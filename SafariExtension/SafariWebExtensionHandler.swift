import SafariServices
import Foundation
import VaultCore
#if os(iOS)
import UIKit
#endif

// Foundation's request context is used only to return one response. The vault
// and all mutable session state stay on MainActor.
private final class SafariReply: @unchecked Sendable {
    let context: NSExtensionContext
    init(_ context: NSExtensionContext) { self.context = context }
    func complete(_ data: Data?) {
        let item = NSExtensionItem()
        item.userInfo = [SFExtensionMessageKey: data.flatMap { $0.count <= 65_536 ? try? JSONSerialization.jsonObject(with: $0) : nil } ?? ["status": "error", "message": "Vault could not complete this request."]]
        context.completeRequest(returningItems: [item])
    }
}

final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    #if os(iOS)
    @MainActor private static let broker = SafariCredentialBroker()
    @MainActor private static var protectionObserver: NSObjectProtocol?
    #endif
    func beginRequest(with context: NSExtensionContext) {
        let reply = SafariReply(context)
        guard let item = context.inputItems.first as? NSExtensionItem,
              let message = item.userInfo?[SFExtensionMessageKey],
              JSONSerialization.isValidJSONObject(message),
              let data = try? JSONSerialization.data(withJSONObject: message), data.count <= 16_384,
              var request = try? JSONDecoder().decode(SafariFillRequest.self, from: data) else { reply.complete(nil); return }
        request.profile = (item.userInfo?[SFExtensionProfileKey] as? UUID)?.uuidString ?? "default"
        guard request.isValid else { reply.complete(nil); return }
        let value = request
        Task { @MainActor in
            #if os(macOS)
            let result = await SafariMacTransport.send(value)
            #else
            if Self.protectionObserver == nil {
                Self.protectionObserver = NotificationCenter.default.addObserver(
                    forName: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil, queue: .main) { _ in
                        Task { @MainActor in Self.broker.invalidate() }
                    }
            }
            let result = await Self.broker.handle(value)
            #endif
            reply.complete(try? JSONEncoder().encode(result))
        }
    }
}
