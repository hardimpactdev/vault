import AppKit

/// The menu bar mark: the `vault-menu.svg` shield as a 20 x 20 template image. While SSH grace runs,
/// its inner chamber holds solid ink that drains from the top, like an hourglass.
enum VaultMenuBarIcon {
    static let size = NSSize(width: 20, height: 20)
    /// The artwork's `viewBox="-110 -135 847 847"`, y down.
    static let viewBox = CGRect(x: -110, y: -135, width: 847, height: 847)

    /// `nil`, 0 and anything below draw the same hollow mark; 1 fills the whole chamber.
    static func image(graceFraction: Double?) -> NSImage {
        let mark = mark(graceFraction: graceFraction)
        // The handler draws at the menu bar's own scale, so the mark is sharp at 1x and 2x.
        let image = NSImage(size: size, flipped: true) { bounds in
            guard let context = NSGraphicsContext.current?.cgContext else { return false }
            context.scaleBy(x: bounds.width / viewBox.width, y: bounds.height / viewBox.height)
            context.translateBy(x: -viewBox.minX, y: -viewBox.minY)
            context.setFillColor(.black)
            context.addPath(mark)
            context.fillPath(using: .evenOdd)
            return true
        }
        image.isTemplate = true
        return image
    }

    /// The shield and its ink as one shape. Two fills would each soften the edge they share and leave
    /// a lighter line between them at 1x.
    private static func mark(graceFraction: Double?) -> CGPath {
        guard let chamber = chamber(graceFraction: graceFraction) else { return shield }
        return shield.union(CGPath(rect: chamber, transform: nil), using: .evenOdd)
    }

    /// The ink in artwork coordinates. Every corner lies inside the solid shield wall, so the fill
    /// meets the chamber's curved edge without a seam and disappears behind the wall at 0.
    static func chamber(graceFraction: Double?) -> CGRect? {
        guard let graceFraction, graceFraction > 0 else { return nil }
        let y = 138 + (1 - min(graceFraction, 1)) * (440 - 138)
        return CGRect(x: 135, y: y, width: 357, height: 442 - y)
    }

    /// The outer shield alone, without the chamber cut-out.
    static var silhouette: CGPath {
        let path = CGMutablePath()
        addOutline(to: path)
        return path
    }

    /// The shield with its chamber; fill with the even-odd rule.
    static var shield: CGPath {
        let path = CGMutablePath()
        addOutline(to: path)
        path.move(to: CGPoint(x: 313.394, y: 140.673))
        path.addCurve(to: CGPoint(x: 140.676, y: 313.392),
                      control1: CGPoint(x: 218.005, y: 140.674), control2: CGPoint(x: 140.677, y: 218.002))
        path.addLine(to: CGPoint(x: 140.676, y: 331.449))
        path.addLine(to: CGPoint(x: 313.232, y: 438.159))
        path.addLine(to: CGPoint(x: 486.115, y: 331.423))
        path.addCurve(to: CGPoint(x: 486.115, y: 313.392),
                      control1: CGPoint(x: 486.115, y: 326.248), control2: CGPoint(x: 486.115, y: 320.268))
        path.addCurve(to: CGPoint(x: 313.394, y: 140.673),
                      control1: CGPoint(x: 486.115, y: 218.002), control2: CGPoint(x: 408.784, y: 140.674))
        path.closeSubpath()
        return path
    }

    private static func addOutline(to path: CGMutablePath) {
        path.move(to: CGPoint(x: 313.394, y: 0))
        path.addCurve(to: CGPoint(x: 626.789, y: 313.392),
                      control1: CGPoint(x: 486.475, y: 0.000595431), control2: CGPoint(x: 626.788, y: 140.31))
        path.addLine(to: CGPoint(x: 626.789, y: 366.172))
        path.addCurve(to: CGPoint(x: 592.492, y: 430.491),
                      control1: CGPoint(x: 626.789, y: 391.987), control2: CGPoint(x: 613.928, y: 416.107))
        path.addLine(to: CGPoint(x: 592.489, y: 430.494))
        path.addLine(to: CGPoint(x: 356.533, y: 588.53))
        path.addLine(to: CGPoint(x: 356.534, y: 588.532))
        path.addCurve(to: CGPoint(x: 270.217, y: 588.532),
                      control1: CGPoint(x: 330.429, y: 606.049), control2: CGPoint(x: 296.323, y: 606.049))
        path.addLine(to: CGPoint(x: 34.2996, y: 430.492))
        path.addLine(to: CGPoint(x: 34.2969, y: 430.491))
        path.addCurve(to: CGPoint(x: 0, y: 366.172),
                      control1: CGPoint(x: 12.8609, y: 416.107), control2: CGPoint(x: 0, y: 391.987))
        path.addLine(to: CGPoint(x: 0, y: 313.392))
        path.addCurve(to: CGPoint(x: 313.394, y: 0),
                      control1: CGPoint(x: 0.000627071, y: 140.31), control2: CGPoint(x: 140.313, y: 0.000362434))
        path.closeSubpath()
    }
}
