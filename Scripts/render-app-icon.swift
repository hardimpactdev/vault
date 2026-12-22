import Foundation

// Export artwork from the DesignKit Playground first with SPECIMEN_EXPORT_BRANDS.
// Copy that canonical artwork rather than reconstructing the SVG and app tile here.
let root = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
let kit = ProcessInfo.processInfo.environment["DESIGNKIT_PATH"].map { URL(fileURLWithPath: $0) }
    ?? root.deletingLastPathComponent().appendingPathComponent("design-kit")
let assets = ProcessInfo.processInfo.environment["DESIGNKIT_BRAND_ASSETS"]
    ?? kit.appendingPathComponent(".build/play/exported-brands").path
let process = Process()
process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
process.arguments = ["python3", kit.appendingPathComponent("scripts/sync-app-icons.py").path,
                     assets, "--vault", root.path]
try process.run()
process.waitUntilExit()
exit(process.terminationStatus)
