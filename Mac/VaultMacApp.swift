import SwiftUI
import DesignKit
import VaultCore

struct VaultMacApp: App {
    @NSApplicationDelegateAdaptor(VaultMacDelegate.self) private var delegate
    var body: some Scene {
        Window("Vault", id: "vault") {
            #if DEBUG
            // VAULT_UI_SCREEN=detail:<id> opens the demo unlocked on that entry.
            MacContentView(vault: MacDemo.enabled ? VaultDemo.session(unlocked: VaultDemo.screen?.hasPrefix("detail:") == true) : nil,
                           selection: VaultDemo.screen.flatMap { $0.hasPrefix("detail:") ? String($0.dropFirst(7)) : nil })
                .frame(minWidth: Kit.windowMinSize.width, minHeight: Kit.windowMinSize.height)
            #else
            MacContentView()
                .frame(minWidth: Kit.windowMinSize.width, minHeight: Kit.windowMinSize.height)
            #endif
        }
        .windowStyle(.hiddenTitleBar)
        .windowBackgroundDragBehavior(.enabled)
        .defaultSize(Kit.windowSize)
        .defaultLaunchBehavior(MacVaultCoordinator.isBackgroundLaunch ? .suppressed : .presented)
        .restorationBehavior(.disabled)
        .commands { VaultDesktopCommands(delegate: delegate) }
    }
}

/// Commands exist even when the browser launch suppresses the main scene.
/// Install SwiftUI's public scene action for an explicit Dock/reopen request.
private struct VaultDesktopCommands: Commands {
    @Environment(\.openWindow) private var openWindow
    let delegate: VaultMacDelegate
    var body: some Commands {
        let _ = delegate.openDesktop = { openWindow(id: "vault") }
        CommandGroup(after: .newItem) {
            Button("Open Vault") { delegate.reopenDesktop() }
        }
    }
}

#if !VAULT_STUDIO
@main
enum VaultEntryPoint {
    @MainActor static func main() {
        if CommandLine.arguments.dropFirst().first == ConnectedAppsAgent.argument { ConnectedAppsAgent.run() }
        #if DEBUG
        if !ChromeNativeHost.isInvocation && MacDemo.runBridgeIfRequested() { return }
        if MacDemo.runCaptureIfRequested() { return }
        #endif
        if CommandLine.arguments.contains("--check-browser-bridge") {
            do {
                let connection = try VaultLocalSocket.connect()
                var timeout = timeval(tv_sec: 3, tv_usec: 0)
                setsockopt(connection, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
                let handle = FileHandle(fileDescriptor: connection, closeOnDealloc: true)
                try ChromeFraming.write(MacSessionBridge.probe, to: handle)
                guard try ChromeFraming.read(from: handle) == MacSessionBridge.ready else { exit(1) }
                print("Vault browser bridge ready; no vault data accessed.")
                exit(0)
            } catch { print("Vault browser bridge unavailable."); exit(1) }
        }
        if ChromeNativeHost.isInvocation { ChromeNativeHost.run() }
        else { VaultMacApp.main() }
    }
}
#endif

extension Notification.Name {
    static let vaultOpenRequested = Notification.Name("VaultOpenRequested")
}

@MainActor final class VaultMacDelegate: NSObject, NSApplicationDelegate {
    private var finishedLaunching = false
    private var connectedApps: ConnectedAppsXPC?
    var menuBar: VaultMenuBarController?
    private var graceSurface: SSHGraceSurface?
    var openDesktop: (() -> Void)?

    func reopenDesktop() {
        if !standalone { MacVaultCoordinator.shared.reopen() }
        openDesktop?()
    }
    private var standalone: Bool {
        #if DEBUG
        if MacDemo.enabled { return true }
        #endif
        return MacVaultCoordinator.isTestHost
    }

    private func startServices() {
        startMenuBar()
        MacSessionBridge.shared.start()
        connectedApps = ConnectedAppsXPC(coordinator: .shared)
        connectedApps?.start()
        SafariSessionBridge.shared.start()
        NativePasskeySessionBridge.shared.start()
        MacSSHAgent.shared.start()
    }

    private func startMenuBar() {
        guard menuBar == nil else { return }
        let menuBar = VaultMenuBarController(coordinator: .shared) { [weak self] in
            // The flyout never activates Vault, so an explicit Open has to. NSApp.activate() alone
            // leaves the other app in front.
            NSApp.activate(ignoringOtherApps: true)
            self?.reopenDesktop()
        }
        menuBar.start()
        self.menuBar = menuBar
        graceSurface = SSHGraceSurface(agent: .shared, menuBar: menuBar)
    }

    func stopMenuBar() {
        graceSurface?.stop()
        graceSurface = nil
        menuBar?.stop()
        menuBar = nil
    }

    /// Everything that must be gone before a new instance starts.
    func prepareForRelaunch() async {
        stopMenuBar()
        connectedApps?.stop()
        connectedApps = nil
        MacSSHAgent.shared.stop()
        await MacSessionBridge.shared.stop()
        await SafariSessionBridge.shared.stop()
        await NativePasskeySessionBridge.shared.stop()
        MacVaultCoordinator.shared.lock()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        #if DEBUG
        MacDemo.showChromeFillIfRequested()
        #endif
        guard !standalone else { return }
        if MacLaunchAtLogin.isLoginLaunch() { MacVaultCoordinator.shared.browserLaunchSuppressed = true }
        MacVaultCoordinator.shared.start()
        startServices()
        MacVaultCoordinator.shared.prepareForRelaunch = { [weak self] in await self?.prepareForRelaunch() }
        MacVaultCoordinator.shared.recoverAfterFailedRelaunch = { [weak self] in
            self?.startServices()
        }
        MacVaultCoordinator.shared.updateWatcher.start()
        finishedLaunching = true
    }
    func applicationDidBecomeActive(_ notification: Notification) {
        guard finishedLaunching, !standalone, !NSApp.isHidden else { return }
        MacVaultCoordinator.shared.desktopActivated()
    }
    // MacWindowCloseObserver locks the session when the desktop window closes.
    // Keep the SSH and browser listeners available for an on-demand unlock.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        reopenDesktop()
        return false
    }
    func applicationWillTerminate(_ notification: Notification) {
        stopMenuBar()
        MacVaultCoordinator.shared.updateWatcher.stop()
        connectedApps?.stop()
        if !standalone { MacSSHAgent.shared.stop(); MacVaultCoordinator.shared.lock() }
    }
}
