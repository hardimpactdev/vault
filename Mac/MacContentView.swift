import SwiftUI
import AppKit
import DesignKit
import VaultCore

/// The window. Locked, it shows the frosted lock screen. Unlocked, a frosted sidebar with the item
/// list and detail next to it, or a page (Settings, Trash, Password health) in their place.
/// The window keeps one size in both states.
struct MacContentView: View {
    @State private var coordinator: MacVaultCoordinator
    @State private var nav = VaultNavigation()
    private var vault: VaultSession { coordinator.vault }
    @Environment(\.scenePhase) private var phase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(vault: VaultSession? = nil, selection: String? = nil) {
        _coordinator = State(initialValue: vault.map { MacVaultCoordinator(vault: $0, defaults: nil, browserLaunch: false) } ?? .shared)
        let nav = VaultNavigation()
        nav.selectedID = selection
        _nav = State(initialValue: nav)
    }

    init(coordinator: MacVaultCoordinator, nav: VaultNavigation = VaultNavigation()) {
        _coordinator = State(initialValue: coordinator)
        _nav = State(initialValue: nav)
    }

    private func activate() {
        if phase == .active { coordinator.activate() }
    }

    /// A lock keeps the place, so unlocking returns to the same page and entry.
    private func lock() {
        coordinator.lock()
    }

    /// Closing the window ends the visit: the next one starts at All items.
    private func close() {
        coordinator.lock()
        nav.reset()
    }

    private func returnToPlace() {
        if vault.isUnlocked && !vault.isUnlocking { nav.unlocked(vault) }
    }

    /// The account the place belongs to. Another account never inherits it.
    private var account: [String]? { vault.cache.map { [$0.server, $0.email] } }

    var body: some View {
        ZStack {
            if vault.isUnlocked {
                VaultWindow(vault: vault, nav: nav, lock: lock) { MacSettingsPage(vault: vault, coordinator: coordinator) }.transition(.opacity)
            } else {
                MacLockScreen(vault: vault, coordinator: coordinator).transition(.opacity)
            }
        }
        .kitAppearance()
        .animation(reduceMotion ? nil : Kit.Motion.slow, value: vault.isUnlocked)
        .ignoresSafeArea()
        .background(KitWindowChrome { window in
            #if DEBUG
            MacDemo.attach(window: window, vault: vault, nav: nav)
            #endif
        })
        .onChange(of: phase, initial: true) { _, value in
            if value == .active { activate() } else { coordinator.deactivate() }
        }
        .onAppear { activate() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in activate() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in coordinator.deactivate() }
        .onReceive(NotificationCenter.default.publisher(for: MacPopupWindow.activationChanged)) { _ in
            coordinator.desktopUnlock.sessionChanged()
            activate()
        }
        .onReceive(NotificationCenter.default.publisher(for: .vaultOpenRequested)) { _ in coordinator.reopen() }
        .onChange(of: vault.busy) { _, busy in if !busy { activate() } }
        .onChange(of: vault.isUnlocked) { _, unlocked in
            coordinator.desktopUnlock.sessionChanged()
            if unlocked { coordinator.changingAccount = false; coordinator.activity(); returnToPlace() } else { nav.locked() }
        }
        .onChange(of: vault.isUnlocking) { _, _ in returnToPlace() }
        .onChange(of: account) { old, _ in if old != nil { nav.reset() } }
        .overlay {
            // Covers the vault while the app is in the background or Touch ID is being asked.
            if phase != .active || (vault.isUnlocking && vault.isUnlocked) {
                ZStack {
                    Color.clear.kitFrosted(state: .active)
                    VaultMarkView(width: 46)
                }
                .ignoresSafeArea()
            }
        }
        .background(DesktopUnlockSurface(visibility: coordinator.desktopUnlock.visibilityChanged,
            escape: coordinator.desktopUnlock.handleEscape,
            acceptsEscape: { !vault.isUnlocked && !coordinator.changingAccount }))
        .background(MacWindowCloseObserver(onClose: close))
        .onDisappear { close() }
        .vaultPrivate()
    }
}

/// The vault filter at the top of the sidebar: all vaults, personal, favorites, folders, organizations
/// and their collections.
