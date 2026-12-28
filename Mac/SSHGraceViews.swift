import DesignKit
import SwiftUI

/// The anchored popover: the approval panels' surface with a caret that points at the icon.
struct SSHPopoverView: View {
    let surface: SSHGraceSurface
    /// Before the first measurement only.
    static let estimatedHeight: CGFloat = 130

    var body: some View {
        let shape = SSHPopoverShape(caretX: surface.caretX)
        SSHFollowUpCard(surface: surface)
            .padding(.top, SSHPopoverShape.caretHeight)
            .frame(width: Kit.Flyout.width)
            .background(KitPopupBackground())
            .clipShape(shape)
            .overlay { shape.strokeBorder(Color.kitBorder, lineWidth: 0.5).allowsHitTesting(false) }
            .kitAppearance()
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("ssh-grace-popover")
    }
}

/// The same requests inside the open flyout, on a raised surface.
struct SSHGraceBand: View {
    let surface: SSHGraceSurface

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: Kit.Radius.group, style: .continuous)
        SSHFollowUpCard(surface: surface)
            .background(Color.kitSurface)
            .clipShape(shape)
            .overlay { shape.strokeBorder(Color.kitSeparator, lineWidth: 0.5).allowsHitTesting(false) }
            .shadow(color: Color.kitRaisedShadow, radius: 1.5, y: 0.5)
            .padding(.horizontal, Kit.columnMargin)
            .padding(.top, Kit.columnMargin)
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("ssh-grace-band")
    }
}

/// Who asks, a hairline, the countdown with its buttons, and then one row per further request. The
/// rows come last, so a new one never moves a button that is about to be clicked.
struct SSHFollowUpCard: View {
    let surface: SSHGraceSurface
    static let iconSize: CGFloat = 38
    static let rowHeight: CGFloat = 26

    var body: some View {
        if let item = surface.primary {
            VStack(alignment: .leading, spacing: 0) {
                header(item)
                hairline
                footer(item)
                if !surface.rows.isEmpty {
                    hairline
                    VStack(spacing: 0) {
                        ForEach(surface.rows) { SSHFollowUpRow(agent: surface.agent, item: $0).frame(height: Self.rowHeight) }
                    }
                    .padding(.vertical, Kit.Space.s)
                }
            }
        }
    }

    private var hairline: some View { Rectangle().fill(Color.kitSeparator).frame(height: 0.5) }

    private func header(_ item: SSHFollowUp) -> some View {
        HStack(alignment: .top, spacing: Kit.Space.l) {
            AccessRequesterIcon(requester: item.requester, size: Self.iconSize, badge: false).id(item.id)
            VStack(alignment: .leading, spacing: 0) {
                VStack(alignment: .leading, spacing: Kit.Space.xxs) {
                    Text(verbatim: item.title).font(.kitTitle).truncationMode(.middle)
                    Text(verbatim: item.subtitle).font(.kitDetail).foregroundStyle(.secondary).truncationMode(.middle)
                }
                .lineLimit(1)
                .frame(height: Self.iconSize)
                if let note = item.note {
                    Text(note).font(.kitDetail).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .padding(Kit.Space.xl)
        .accessibilityElement(children: .combine)
    }

    private func footer(_ item: SSHFollowUp) -> some View {
        let agent = surface.agent
        return HStack(spacing: Kit.Space.m) {
            SSHCountdown(agent: agent, veto: item.state == .waiting ? item.veto : nil)
            Spacer(minLength: Kit.Space.m)
            if item.state == .waiting {
                Button("Cancel") { agent.endGrace() }
                    .buttonStyle(SSHCapsuleButtonStyle())
                    .accessibilityIdentifier("ssh-grace-cancel")
                Button("Sign now") { agent.signWaitingNow() }
                    .buttonStyle(SSHCapsuleButtonStyle(primary: true))
                    .accessibilityIdentifier("ssh-grace-sign-now")
            } else if agent.grace != nil {
                Button("End grace", role: .destructive) { agent.endGrace() }
                    .buttonStyle(SSHCapsuleButtonStyle())
                    .accessibilityIdentifier("ssh-grace-end")
            }
        }
        // As high without a button as with one.
        .frame(height: Kit.controlHeight)
        .padding(.horizontal, Kit.Space.xl)
        .padding(.vertical, Kit.Space.l)
    }
}

/// The ring and the time left: of the countdown to a signature, or else of the grace period.
private struct SSHCountdown: View {
    let agent: MacSSHAgent
    let veto: SSHFollowUp.Veto?

    var body: some View {
        let left = veto.map { max(.zero, $0.signsAt - agent.time) }
        HStack(spacing: Kit.Space.m) {
            SSHGraceRing(fraction: veto.flatMap { veto in left.map { $0 / veto.duration } } ?? agent.graceFraction ?? 0, size: 18)
            Group {
                if let left { Text("Signs in \(SSHGrace.seconds(left)) s") }
                else if let left = agent.graceLeft { Text("SSH grace, \(SSHGrace.clock(left)) left") }
                else { Text("SSH grace ended") }
            }
            .font(.kitLabel).monospacedDigit().lineLimit(1).fixedSize()
        }
    }
}

/// A further request of the same burst.
private struct SSHFollowUpRow: View {
    let agent: MacSSHAgent
    let item: SSHFollowUp

    var body: some View {
        HStack(spacing: Kit.Space.m) {
            AccessRequesterIcon(requester: item.requester, size: 16, badge: false)
            Text(verbatim: item.title).lineLimit(1).truncationMode(.middle).layoutPriority(1)
            if let peer = item.requester.sshPeer {
                Text(verbatim: peer).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: Kit.Space.m)
            switch item.state {
            case .waiting:
                if let veto = item.veto {
                    Text("\(SSHGrace.seconds(veto.signsAt - agent.time)) s").monospacedDigit().foregroundStyle(.secondary)
                }
            case .signed: KitIconImage(.done, size: 12).foregroundStyle(Color.kitSuccessIcon).accessibilityLabel("Signed")
            case .cancelled, .denied, .withdrawn:
                KitIconImage(.clear, size: 12).foregroundStyle(Color.kitErrorText).accessibilityLabel("Not signed")
            }
        }
        .font(.kitDetail)
        .padding(.horizontal, Kit.Space.xl)
        .accessibilityElement(children: .combine)
    }
}

/// In the flyout's header: `◔ 0:42 ×`. A click ends the grace period.
struct SSHGraceChip: View {
    let agent: MacSSHAgent
    @State private var hovering = false

    var body: some View {
        if let left = agent.graceLeft {
            Button { agent.endGrace() } label: {
                HStack(spacing: Kit.Space.s) {
                    SSHGraceRing(fraction: agent.graceFraction ?? 0, size: 16)
                    Text(SSHGrace.clock(left)).font(.kitButton).monospacedDigit()
                    KitIconImage(.close, size: 9, weight: .semibold).foregroundStyle(.secondary)
                }
                .padding(.leading, Kit.Space.s).padding(.trailing, Kit.Space.m)
                .frame(height: 24)
                .background(hovering ? Color.kitSelection : Color.kitTile, in: Capsule())
                .contentShape(Capsule())
            }
            .buttonStyle(.plain)
            .fixedSize()
            .onHover { hovering = $0 }
            .help("End SSH grace")
            .accessibilityLabel("End SSH grace, \(SSHGrace.clock(left)) left")
            .accessibilityIdentifier("ssh-grace-chip")
        }
    }
}

/// Empties clockwise from the top.
struct SSHGraceRing: View {
    let fraction: Double
    let size: CGFloat
    private let width: CGFloat = 2

    var body: some View {
        ZStack {
            Circle().inset(by: width / 2).stroke(Color.kitSelection, lineWidth: width)
            Circle().inset(by: width / 2).rotation(.degrees(-90)).trim(from: 0, to: min(1, max(0, fraction)))
                .stroke(Color.kitInk, style: StrokeStyle(lineWidth: width, lineCap: .round))
                .opacity(fraction > 0 ? 1 : 0)
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

/// DesignKit's 28 pt button in a capsule. Destructive only turns the text red.
struct SSHCapsuleButtonStyle: ButtonStyle {
    var primary = false

    func makeBody(configuration: Configuration) -> some View { Label(configuration: configuration, primary: primary) }

    private struct Label: View {
        let configuration: ButtonStyleConfiguration
        let primary: Bool
        @State private var hovering = false

        private var text: Color {
            primary ? .kitOnInk : configuration.role == .destructive ? .red : .primary
        }

        var body: some View {
            configuration.label
                .font(.kitButton).foregroundStyle(text).lineLimit(1)
                .padding(.horizontal, 14)
                .frame(height: Kit.controlHeight)
                .background {
                    Capsule().fill(primary ? Color.kitInk : Color.kitRaised)
                    if !primary { Capsule().fill(Color.primary.opacity(configuration.isPressed ? 0.09 : hovering ? 0.04 : 0)) }
                }
                .overlay { if !primary { Capsule().strokeBorder(Color.kitBorder, lineWidth: 0.5) } }
                .shadow(color: Color.kitRaisedShadow, radius: 1.5, y: 0.5)
                .contentShape(Capsule())
                .scaleEffect(configuration.isPressed ? 0.97 : 1)
                .animation(Kit.Motion.fast, value: configuration.isPressed)
                .onHover { hovering = $0 }
        }
    }
}

/// A 16 pt rounded rectangle with a caret on its top edge.
struct SSHPopoverShape: InsettableShape {
    static let cornerRadius: CGFloat = 16
    static let caretHeight: CGFloat = 8
    private static let caretHalfWidth: CGFloat = 10
    var caretX: CGFloat
    var inset: CGFloat = 0

    /// Under the icon's centre, clear of the rounded corners.
    static func caretX(pointingAt x: CGFloat, from frame: NSRect) -> CGFloat {
        let edge = cornerRadius + caretHalfWidth
        return min(max(x - frame.minX, edge), frame.width - edge)
    }

    func inset(by amount: CGFloat) -> SSHPopoverShape {
        var shape = self
        shape.inset += amount
        return shape
    }

    func path(in rect: CGRect) -> Path {
        let top = rect.minY + Self.caretHeight + inset
        let body = CGRect(x: rect.minX + inset, y: top, width: rect.width - 2 * inset, height: rect.maxY - inset - top)
        let x = rect.minX + caretX, half = Self.caretHalfWidth
        var caret = Path()
        caret.move(to: CGPoint(x: x - half, y: top + 1))
        caret.addLine(to: CGPoint(x: x - half, y: top))
        caret.addLine(to: CGPoint(x: x - 2, y: rect.minY + inset + 1.5))
        caret.addQuadCurve(to: CGPoint(x: x + 2, y: rect.minY + inset + 1.5), control: CGPoint(x: x, y: rect.minY + inset - 0.5))
        caret.addLine(to: CGPoint(x: x + half, y: top))
        caret.addLine(to: CGPoint(x: x + half, y: top + 1))
        caret.closeSubpath()
        return Path(roundedRect: body, cornerRadius: Self.cornerRadius - inset, style: .continuous).union(caret)
    }
}
