import AppKit

@MainActor enum MacClipboard {
    private static var ownedChange: Int?
    static func clearOwned() {
        if NSPasteboard.general.changeCount == ownedChange { NSPasteboard.general.clearContents() }
        ownedChange = nil
    }
    static func copy(_ value: String, lifetime: TimeInterval = 60) {
        let board = NSPasteboard.general
        board.prepareForNewContents(with: .currentHostOnly)
        board.setString(value, forType: .string)
        // Mark sensitive contents and opt out of Universal Clipboard.
        board.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        let change = board.changeCount
        ownedChange = change
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(max(0, lifetime)))
            if board.changeCount == change { board.clearContents() }
        }
    }
}
