// swift-tools-version: 6.2
import PackageDescription

// The portable, non-UI half of Vault. Every app and extension links this one library.
// Public Suffix List lookups read the list from the app bundle; see PublicSuffix.swift.
let package = Package(
    name: "VaultCore",
    platforms: [.iOS("26.2"), .macOS("27.0")],
    products: [.library(name: "VaultCore", targets: ["VaultCore"])],
    dependencies: [.package(path: "../../Vendor/BitwardenSdk")],
    targets: [
        .target(name: "VaultCore", dependencies: ["BitwardenSdk"]),
        .testTarget(name: "VaultCoreTests", dependencies: ["VaultCore", "BitwardenSdk"]),
    ]
)
