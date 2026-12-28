import SwiftUI
import Combine
import ImageIO
import DesignKit
import VaultCore
#if os(macOS)
import AppKit
#else
import UIKit
#endif

// How Vault's entries look in DesignKit, on the Mac and on iPhone and iPad.

extension VaultSection {
    var icon: KitIcon {
        switch self {
        case .trash: .trash
        case .health: .health
        case .all: .allItems
        case .favorites: .favorite
        case .passwords: .key
        case .codes: .clock
        case .notes: .note
        case .databases: .database
        case .sshKeys: .terminal
        case .cards: .card
        case .identities: .identity
        }
    }
}

extension VaultItem {
    /// The second line in the item list.
    var listSubtitle: String {
        if requiresMasterPassword { return "Master password required" }
        if let database { return "\(database.driverTitle) · \(database.host)" }
        if type == .sshKey, let fingerprint = sshFingerprint { return fingerprint }
        if let username, !username.isEmpty { return username }
        return typeLabel
    }
}

extension View {
    /// Observation handles session changes immediately. Recheck durable
    /// state too, since an extension can change the queue without a notification.
    @MainActor
    func protectDraft(_ access: @escaping () -> VaultSession.EditorAccess,
                      close: @escaping () -> Void) -> some View {
        let state = access()
        return disabled(state != .allowed)
            .accessibilityHidden(state != .allowed)
            .overlay {
                if state != .allowed {
                    Color.kitContent.ignoresSafeArea().overlay { ProgressView() }
                }
            }
            .onChange(of: state, initial: true) { _, value in
                if value == .denied { close() }
            }
            .onReceive(Timer.publish(every: 1, on: .main, in: .common).autoconnect()) { _ in
                if access() == .denied { close() }
            }
    }

    /// Hides the view from screenshots, screen sharing and redacted previews. Demo mode (debug builds
    /// only, made-up entries) leaves it visible so its screens can be captured.
    func vaultPrivate() -> some View {
        #if DEBUG
        privacySensitive(!VaultDemo.enabled)
        #else
        privacySensitive()
        #endif
    }
}

/// Copies a secret for a limited time, on this device only.
@MainActor enum VaultClipboard {
    static func copy(_ value: String, lifetime: TimeInterval = 60) {
        #if os(macOS)
        MacClipboard.copy(value, lifetime: lifetime)
        #else
        UIPasteboard.general.setItems([["public.utf8-plain-text": value]],
                                      options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(max(1, lifetime))])
        #endif
    }
}

/// What the window shows: a section of items (list and detail), or one of the pages that take their place.
@MainActor @Observable
final class VaultNavigation {
    enum Page: Equatable { case settings, trash, health }

    var section: VaultSection = .all
    var page: Page?
    var selectedID: String?
    var search = ""
    var scope: VaultScope = .all
    var tags = VaultTagFilter()

    func show(_ section: VaultSection) {
        page = nil
        self.section = section
        selectedID = nil
        search = ""
    }

    func open(_ page: Page) {
        self.page = page
        selectedID = nil
        search = ""
    }

    /// A lock keeps the place: the page, the section, the vault filter, the search and the open
    /// entry. Tag names are vault content, so the tag filter goes with the lock.
    func locked() {
        tags = VaultTagFilter()
    }

    /// After an unlock, drop what the vault no longer has. Call it once the unlock has ended:
    /// entries and folders that wait for a sync load after the vault opens.
    func unlocked(_ vault: VaultSession) {
        if let id = selectedID, !vault.displayItems.contains(where: { $0.id == id }) { selectedID = nil }
        if !scope.isAvailable(organizations: vault.organizations, collections: vault.collections, folders: vault.folders) {
            scope = .all
        }
    }

    /// Sign-out, another account, or a closed window start again at All items.
    func reset() {
        page = nil
        section = .all
        selectedID = nil
        search = ""
        scope = .all
        tags = VaultTagFilter()
    }
}

/// The Vault mark, drawn in the current text colour.
