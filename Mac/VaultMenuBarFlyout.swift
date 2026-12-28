import DesignKit
import SwiftUI

/// The panel under Vault's menu bar icon: one header with the two actions, then the latest SSH
/// requests. A locked vault shows no activity.
struct VaultMenuBarFlyout: View {
    let controller: VaultMenuBarController
    static let lockedMessage = "The next SSH request unlocks Vault with Touch ID."
    static let emptyMessage = "No recent SSH requests"
    static func lockTitle(unlocked: Bool) -> String { unlocked ? "Lock" : "Unlock" }

    var body: some View {
        let unlocked = controller.isUnlocked
        KitFlyout(fitsContent: true) {
            HStack(spacing: Kit.Space.m) {
                KitFlyoutTitle("Vault")
                GraceChipSlot(controller: controller)
            }
        } actions: {
            KitToolbarButton(Self.lockTitle(unlocked: unlocked)) {
                if unlocked { controller.lock() } else { controller.open() }
            }
            .accessibilityIdentifier("menubar-lock")
            KitToolbarButton("Open") { controller.open() }
                .accessibilityIdentifier("menubar-open")
        } content: {
            VStack(alignment: .leading, spacing: 0) {
                if unlocked, let band = controller.focalBand { band }
                switch controller.activity {
                case .locked:
                    message(Self.lockedMessage).padding(.top, Kit.Space.xl)
                case .empty:
                    recentTitle
                    message(Self.emptyMessage).padding(.top, Kit.Space.xs)
                case .recent(let entries):
                    recentTitle
                    ForEach(entries) { entry in
                        if entry.id != entries.first?.id {
                            Rectangle().fill(Color.kitSeparator).frame(height: 0.5)
                        }
                        MenuBarSSHRow(entry: entry)
                    }
                }
            }
            // The scroll view takes its content's width, and the header takes the scroll view's.
            // Short content must not narrow either.
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .kitAppearance()
    }

    private var recentTitle: some View {
        Text("Recent SSH")
            .font(.kitSection).foregroundStyle(.secondary)
            .padding(.horizontal, Kit.columnContent)
            .padding(.top, Kit.Space.xl).padding(.bottom, Kit.Space.xs)
            .accessibilityAddTraits(.isHeader)
    }

    private func message(_ text: String) -> some View {
        Text(text)
            .font(.kitDetail).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, Kit.columnContent)
    }
}

/// Reads the grace fraction on its own, so a countdown never lays out the rest of the flyout.
private struct GraceChipSlot: View {
    let controller: VaultMenuBarController
    var body: some View {
        if controller.showsGraceChip, let chip = controller.graceChip { chip }
    }
}

private struct MenuBarSSHRow: View {
    let entry: SSHRecentRequest

    var body: some View {
        // The time is read when the flyout opens. Nothing ticks for it while it is open.
        let time = Kit.ago(entry.date).capitalizedFirst
        let allowed = entry.outcome == .allowed
        HStack(spacing: Kit.Space.l) {
            AccessRequesterIcon(requester: entry.requester, size: 38, badge: false)
            VStack(alignment: .leading, spacing: Kit.Space.xxs) {
                Text(verbatim: entry.title).font(.kitBody).lineLimit(1).truncationMode(.middle)
                Text(verbatim: entry.detail).font(.kitDetail).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            Text(verbatim: time).font(.kitDetail).foregroundStyle(.secondary).lineLimit(1).fixedSize()
            KitIconImage(allowed ? .done : .clear, size: 14)
                .foregroundStyle(allowed ? Color.kitSuccessIcon : Color.kitErrorText)
                .help(entry.outcome.title)
        }
        .padding(.horizontal, Kit.columnContent)
        .padding(.vertical, Kit.Space.m)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(verbatim: "\(entry.title), \(entry.detail), \(entry.outcome.title), \(time)"))
    }
}
