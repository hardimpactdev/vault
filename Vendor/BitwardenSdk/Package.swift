// swift-tools-version: 5.9
import PackageDescription

// Official sdk-swift bindings at 3c96769f1cbd72485f87264d17c8787dd1cf762f.
// iOS binaries are the upstream release; macOS arm64 adds a web-client-data binding to
// sdk-internal commit 7d5b1010297d6f2352b55c3d2ff27352e37433cd.
let package = Package(name: "BitwardenSdk", platforms: [.iOS(.v13), .macOS(.v14)],
    products: [.library(name: "BitwardenSdk", targets: ["BitwardenSdk", "BitwardenFFI"])],
    targets: [
        .target(name: "BitwardenSdk", dependencies: ["BitwardenFFI", "BitwardenSdkSupport"],
                swiftSettings: [.unsafeFlags(["-suppress-warnings"])]),
        .target(name: "BitwardenSdkSupport"),
        .binaryTarget(name: "BitwardenFFI", path: "BitwardenFFI.xcframework")
    ])
