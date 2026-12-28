import SwiftUI
import DesignKit
import VaultCore

// Parts of the browser request window, shared with the AutoFill extension's sheet.

/// Rows on a rounded surface, as the app's lists group them. Long lists scroll after six rows.
struct BrowserRequestList<Content: View>: View {
    let count: Int
    @ViewBuilder let content: Content
    private static var padding: CGFloat { 4 }
    private static var visibleRows: Int { 6 }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: Kit.Radius.row + Self.padding, style: .continuous)
        Group {
            if count > Self.visibleRows {
                ScrollView { rows.padding(Self.padding) }
                    .frame(height: (CGFloat(Self.visibleRows) + 0.5) * BrowserRequestRow.height + Self.padding)
            } else {
                rows.padding(Self.padding)
            }
        }
        .background(Color.kitSurface, in: shape)
        .overlay(shape.strokeBorder(Color.kitSeparator, lineWidth: 0.5))
    }
}

extension BrowserRequestList {
    /// Hairlines between rows that run to the container's edges.
    private var rows: some View {
        Group(subviews: content) { subviews in
            VStack(spacing: 0) {
                ForEach(subviews) { subview in
                    if subview.id != subviews.first?.id {
                        Rectangle().fill(Color.kitSeparator).frame(height: 0.5).padding(.horizontal, -Self.padding)
                    }
                    subview
                }
            }
        }
    }
}

/// An account in the list: icon tile, name and username, an optional note on the right.
struct BrowserRequestRow: View {
    let item: VaultItem?
    let server: String?
    let title: String
    let detail: String
    var trailing: String?
    let action: () -> Void
    @State private var hovering = false
    static let height: CGFloat = 44

    var body: some View {
        Button(action: action) {
            HStack(spacing: 10) {
                if let item { ItemIcon(item: item, server: server, size: 26) }
                else {
                    KitIconImage(.key, size: 13).foregroundStyle(.secondary)
                        .frame(width: 26, height: 26)
                        .background(Color.kitTile, in: RoundedRectangle(cornerRadius: 26 * 0.24, style: .continuous))
                }
                VStack(alignment: .leading, spacing: 1) {
                    Text(verbatim: title).font(.kitBody).lineLimit(1)
                    if !detail.isEmpty {
                        Text(verbatim: detail).font(.kitDetail).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
                Spacer(minLength: 8)
                if let trailing { Text(trailing).font(.kitDetail).foregroundStyle(.secondary) }
                KitIconImage(.chevronRight, size: 10, weight: .semibold).foregroundStyle(.tertiary)
            }
            .padding(.horizontal, Kit.rowInset - 4)
            .frame(height: Self.height)
            .background(hovering ? Color.kitHover : .clear, in: RoundedRectangle(cornerRadius: Kit.Radius.row, style: .continuous))
            .contentShape(RoundedRectangle(cornerRadius: Kit.Radius.row, style: .continuous))
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
    }
}
