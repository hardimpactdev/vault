import SwiftUI

#if os(iOS)
import UIKit
typealias PlatformImage = UIImage
extension UIImage { static func make(_ image: CGImage) -> UIImage { UIImage(cgImage: image) } }
extension Image { init(platformImage: UIImage) { self.init(uiImage: platformImage) } }
#else
import AppKit
typealias PlatformImage = NSImage
extension NSImage { static func make(_ image: CGImage) -> NSImage { NSImage(cgImage: image, size: .zero) } }
extension Image { init(platformImage: NSImage) { self.init(nsImage: platformImage) } }
#endif
