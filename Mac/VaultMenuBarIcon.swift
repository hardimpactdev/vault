import AppKit

/// The Vault shield for the menu bar: `vault-menu.svg` in a 20 pt template image.
///
/// The shield's chamber doubles as an hourglass. A grace fraction of 1 fills it, and it drains
/// from the top as the fraction falls. At 0 it is the hollow idle mark again.
@MainActor enum VaultMenuBarIcon {
    static let size = NSSize(width: 20, height: 20)
    /// The hollow mark, for idle and locked.
    static let idle = render(nil)

    static func image(graceFraction: Double?) -> NSImage {
        guard let fraction = chamberFraction(graceFraction) else { return idle }
        return render(fraction)
    }

    /// The visible part of a grace fraction, or nil for the hollow mark.
    nonisolated static func chamberFraction(_ value: Double?) -> Double? {
        guard let value, value > 0 else { return nil }
        return min(value, 1)
    }

    private static func render(_ fraction: Double?) -> NSImage {
        let path = path(graceFraction: fraction)
        // A drawing handler runs again for each display scale, so 1x and 2x are both sharp.
        let image = NSImage(size: size, flipped: true) { _ in
            guard let context = NSGraphicsContext.current?.cgContext else { return false }
            let scale = 20.0 / 847.0
            context.scaleBy(x: scale, y: scale)
            context.translateBy(x: 110, y: 135)
            context.addPath(path)
            context.setFillColor(.black)
            context.fillPath(using: .evenOdd)
            return true
        }
        image.isTemplate = true
        image.accessibilityDescription = "Vault"
        return image
    }

    /// In SVG units, y down. The filled chamber joins the shield in one path: two separate
    /// antialiased fills would leave a faint line where they meet.
    static func path(graceFraction: Double?) -> CGPath {
        guard let fraction = chamberFraction(graceFraction) else { return shield }
        // Below 440 the rectangle lies inside the solid shield, so its ends never show.
        let top = 138 + (1 - fraction) * (440 - 138)
        let chamber = CGPath(rect: CGRect(x: 135, y: top, width: 357, height: 442 - top), transform: nil)
        return shield.union(chamber, using: .evenOdd)
    }

    /// The outer shield and its chamber cutout, exactly as in `vault-menu.svg`.
    static let shield: CGPath = {
        func point(_ x: Double, _ y: Double) -> CGPoint { CGPoint(x: x, y: y) }
        let path = CGMutablePath()
        path.move(to: point(313.394, 0))
        path.addCurve(to: point(626.789, 313.392), control1: point(486.475, 0.000595431), control2: point(626.788, 140.31))
        path.addLine(to: point(626.789, 366.172))
        path.addCurve(to: point(592.492, 430.491), control1: point(626.789, 391.987), control2: point(613.928, 416.107))
        path.addLine(to: point(592.489, 430.494))
        path.addLine(to: point(356.533, 588.53))
        path.addLine(to: point(356.534, 588.532))
        path.addCurve(to: point(270.217, 588.532), control1: point(330.429, 606.049), control2: point(296.323, 606.049))
        path.addLine(to: point(34.2996, 430.492))
        path.addLine(to: point(34.2969, 430.491))
        path.addCurve(to: point(0, 366.172), control1: point(12.8609, 416.107), control2: point(0, 391.987))
        path.addLine(to: point(0, 313.392))
        path.addCurve(to: point(313.394, 0), control1: point(0.000627071, 140.31), control2: point(140.313, 0.000362434))
        path.closeSubpath()
        path.move(to: point(313.394, 140.673))
        path.addCurve(to: point(140.676, 313.392), control1: point(218.005, 140.674), control2: point(140.677, 218.002))
        path.addLine(to: point(140.676, 331.449))
        path.addLine(to: point(313.232, 438.159))
        path.addLine(to: point(486.115, 331.423))
        path.addCurve(to: point(486.115, 313.392), control1: point(486.115, 326.248), control2: point(486.115, 320.268))
        path.addCurve(to: point(313.394, 140.673), control1: point(486.115, 218.002), control2: point(408.784, 140.674))
        path.closeSubpath()
        return path
    }()
}
