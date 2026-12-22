import AppKit

/// Independent browser-window surrogate. Public text only; no browser, account,
/// network or credential APIs. Launched and terminated only by the native test.
@MainActor final class FocusPeer: NSObject, NSApplicationDelegate {
    var window: NSWindow!
    let field = NSTextField(string: "")
    func applicationDidFinishLaunching(_ notification: Notification) {
        window = NSWindow(contentRect: NSRect(x: 180, y: 140, width: 650, height: 450),
            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.title = "Public browser-window fixture"
        field.placeholderString = "Public typing fixture"
        window.contentView = field
        activate()
        window.makeFirstResponder(field)
        print(window.windowNumber); fflush(stdout)
    }
    func activate() {
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }
}
@main @MainActor struct Main {
    static func main() {
        let app = NSApplication.shared, peer = FocusPeer()
        app.setActivationPolicy(.regular); app.delegate = peer
        FileHandle.standardInput.readabilityHandler = { input in
            let data = input.availableData
            Task { @MainActor in
                let command = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                if data.isEmpty { app.terminate(nil) }
                else if command == "text" {
                    print("text=" + (peer.field.currentEditor()?.string ?? peer.field.stringValue)); fflush(stdout)
                } else if command == "key" {
                    print(peer.window.isKeyWindow ? "key" : "not-key"); fflush(stdout)
                } else if command == "move" {
                    peer.window.setFrameOrigin(NSPoint(x: peer.window.frame.minX + 100, y: peer.window.frame.minY))
                } else if command == "yield", let host = NSRunningApplication(processIdentifier: getppid()) {
                    app.yieldActivation(to: host)
                    host.activate(from: .current, options: [])
                } else { peer.activate() }
            }
        }
        app.run()
    }
}
