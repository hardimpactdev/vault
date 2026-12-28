import DesignKit
import SwiftUI

/// The flyout under the menu bar icon: Vault's two actions and the last SSH requests.
struct VaultMenuBarFlyout: View {
    static let lockedMessage = "The next SSH request unlocks Vault with Touch ID."
    static let emptyMessage = "No recent SSH requests"

    enum Content: Equatable { case locked, empty, requests([AccessEntry]) }

    let controller: VaultMenuBarController

    /// While Vault is locked the recent requests are not read at all.
    static func content(_ controller: VaultMenuBarController) -> Content {
        guard controller.vault.isUnlocked else { return .locked }
        let entries = controller.history.recentSSH()
        return entries.isEmpty ? .empty : .requests(entries)
    }

    var body: some View {
        KitFlyout(fitsContent: true) {
            HStack(spacing: Kit.Space.m) {
                KitFlyoutTitle("Vault")
                if controller.isGraceActive, let chip = controller.graceChip { chip }
            }
        } actions: {
            ForEach(controller.headerActions, id: \.self) { action in
                KitToolbarButton(action.title) { controller.perform(action) }
            }
        } content: {
            // The header is as wide as the content, so short text must not narrow it.
            Color.clear.frame(maxWidth: .infinity).frame(height: 0)
            if controller.vault.isUnlocked, let band = controller.focalBand { band }
            switch Self.content(controller) {
            case .locked: message(Self.lockedMessage).padding(.top, Kit.Space.xl)
            case .empty: recent { message(Self.emptyMessage) }
            case .requests(let entries):
                recent {
                    ForEach(entries) { entry in
                        if entry.id != entries.first?.id {
                            Rectangle().fill(Color.kitSeparator).frame(height: 0.5)
                        }
                        RecentSSHRow(entry: entry)
                    }
                }
            }
        }
        .onGeometryChange(for: CGSize.self) { $0.size } action: { controller.resizeFlyout(to: $0) }
        // Keeps the header in place while the window catches up with a new height.
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .kitAppearance()
        .vaultPrivate()
    }

    private func recent<Rows: View>(@ViewBuilder rows: () -> Rows) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("Recent SSH")
                .font(.kitSection)
                .foregroundStyle(.secondary)
                .padding(.horizontal, Kit.columnContent)
                .padding(.top, Kit.Space.xl)
                .padding(.bottom, Kit.Space.xs)
                .accessibilityAddTraits(.isHeader)
            rows()
        }
    }

    private func message(_ text: String) -> some View {
        Text(verbatim: text)
            .font(.kitBody)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, Kit.columnContent)
            .padding(.vertical, Kit.Space.xs)
    }
}

struct RecentSSHRow: View {
    let entry: AccessEntry

    /// The section already says SSH, and the time stays short, so names and outcomes fit beside it.
    static func detail(_ entry: AccessEntry) -> String {
        "\(entry.operation == .sshUnlock ? "Unlock" : "Signature") · \(entry.outcome.title)"
    }

    static func time(_ date: Date, now: Date = .now) -> String {
        guard now.timeIntervalSince(date) >= 60 else { return "just now" }
        let formatter = RelativeDateTimeFormatter()
        formatter.unitsStyle = .short
        formatter.dateTimeStyle = .named
        return formatter.localizedString(for: date, relativeTo: now)
    }

    var body: some View {
        HStack(spacing: Kit.Space.l) {
            AccessRequesterIcon(requester: entry.requester, size: 38, badge: false)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Kit.Space.xxs) {
                Text(verbatim: entry.name).font(.kitBody).lineLimit(1)
                Text(verbatim: Self.detail(entry)).font(.kitDetail).foregroundStyle(.secondary).lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            HStack(spacing: Kit.Space.s) {
                Text(verbatim: Self.time(entry.date)).font(.kitDetail).foregroundStyle(.secondary).fixedSize()
                KitIconImage(entry.outcome == .allowed ? .done : .clear, size: 14)
                    .foregroundStyle(entry.outcome == .allowed ? Color.kitSuccessIcon : .kitErrorText)
                    .accessibilityHidden(true)
            }
        }
        .padding(.horizontal, Kit.columnContent)
        .padding(.vertical, Kit.Space.m)
        .accessibilityElement(children: .combine)
    }
}
