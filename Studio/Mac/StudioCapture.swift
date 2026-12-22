import AppKit
import SwiftUI
import DesignKit

/// Uses the same window capture path as Vault's existing fixture harness.
@MainActor enum StudioCapture {
    static func runIfRequested() -> Bool {
        guard ProcessInfo.processInfo.environment["VAULT_STUDIO_CAPTURE"] == "1" else { return false }
        Task { await run(); NSApp.terminate(nil) }
        NSApplication.shared.run()
        return true
    }

    private static func run() async {
        let env = ProcessInfo.processInfo.environment
        let entries = StudioCatalog.surfaces.filter {
            ($0.platforms.contains("Mac") || $0.platforms.contains("Extension")) &&
                (env["VAULT_STUDIO_SURFACE"] == nil || env["VAULT_STUDIO_SURFACE"] == $0.id)
        }
        if env["VAULT_STUDIO_LAYOUT_AUDIT"] == "1" { checkClippingRegression() }
        for appearance in ["light", "dark"] {
            NSApp.appearance = NSAppearance(named: appearance == "light" ? .aqua : .darkAqua)
            UserDefaults.standard.set(appearance, forKey: "studio.appearance")
            NSApp.activate(ignoringOtherApps: true)
            if env["VAULT_STUDIO_SURFACE"] == nil {
                let shell = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1280, height: 850),
                    styleMask: [.titled, .closable, .fullSizeContentView], backing: .buffered, defer: false)
                shell.isReleasedWhenClosed = false
                shell.titleVisibility = .hidden; shell.titlebarAppearsTransparent = true
                shell.contentView = NSHostingView(rootView: StudioWindow().preferredColorScheme(appearance == "light" ? .light : .dark))
                shell.center(); shell.makeKeyAndOrderFront(nil)
                try? await Task.sleep(for: .milliseconds(900))
                await MacDemo.captureNative(shell, "studio-\(appearance)")
                shell.close()
            }
            for surface in entries {
                for state in surface.states where env["VAULT_STUDIO_STATE"] == nil || env["VAULT_STUDIO_STATE"] == state.id {
                    let fixture = StudioFixture(surface: surface, state: state.id)
                    fixture.prepareMac()
                    let window = StudioPreviewWindows.make(fixture: fixture, appearance: appearance, borderless: true)
                    window.center(); window.makeKeyAndOrderFront(nil)
                    try? await Task.sleep(for: .milliseconds(700))
                    await waitForWeb(fixture)
                    await MacDemo.captureNative(window, "\(surface.id)-\(state.id)-\(appearance)")
                    print("STUDIO_RENDERED|\(surface.id)|\(state.id)|\(appearance)")
                    fflush(stdout)
                    window.close()
                    if surface.id == "unlock" {
                        await captureUnlock(fixture, appearance: appearance, size: CGSize(width: 900, height: 560), name: "small")
                        if state.id == "touch-id" {
                            await captureUnlock(fixture, appearance: appearance, size: CGSize(width: 1440, height: 900), name: "large")
                        }
                    }
                    if env["VAULT_STUDIO_LAYOUT_AUDIT"] == "1" {
                        await auditCanvas(fixture: fixture, appearance: appearance)
                    }

                }
            }
        }
    }
    private static func captureUnlock(_ source: StudioFixture, appearance: String, size: CGSize, name: String) async {
        let fixture = StudioFixture(surface: source.surface, state: source.state)
        fixture.prepareMac()
        let root = StudioMacPreview(fixture: fixture)
            .frame(width: size.width, height: size.height)
            .preferredColorScheme(appearance == "light" ? .light : .dark)
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: size),
            styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.appearance = NSApp.appearance
        window.contentView = NSHostingView(rootView: root)
        window.center(); window.makeKeyAndOrderFront(nil)
        try? await Task.sleep(for: .milliseconds(700))
        await MacDemo.captureNative(window, "unlock-\(fixture.state)-\(appearance)-\(name)")
        window.close()
    }
    private static func waitForWeb(_ fixture: StudioFixture) async {
        guard fixture.surface.platforms.contains("Extension") else { return }
        let key = fixture.surface.id + "|" + fixture.state
        for _ in 0..<100 where !StudioWebState.isReady(key) {
            try? await Task.sleep(for: .milliseconds(100))
        }
        guard StudioWebState.isReady(key) else {
            print("STUDIO_CAPTURE_FAILED|\(key)|web-content-not-ready"); fflush(stdout); exit(1)
        }
    }

    private static func checkClippingRegression() {
        let surface = StudioCatalog.surfaces.first { $0.id == "edit-note" }!
        let fixture = StudioFixture(surface: surface, state: "new")
        let legacy = NSHostingView(rootView: StudioMacPreview(fixture: fixture)
            .frame(width: surface.width, height: surface.height).clipped())
        let native = NSHostingView(rootView: StudioPreviewSurface(fixture: fixture))
        guard native.fittingSize.height == 680, legacy.fittingSize.height == 640 else {
            print("STUDIO_CAPTURE_FAILED|clipping-regression-control"); fflush(stdout); exit(1)
        }
        print("STUDIO_LAYOUT_CONTROL|legacy-height=640|native-height=680|legacy-rejected")
        fflush(stdout)
    }

    private static func auditCanvas(fixture: StudioFixture, appearance: String) async {
        for (name, size) in [("compact", CGSize(width: 420, height: 430)), ("large", CGSize(width: 820, height: 720))] {
            let metrics = StudioCanvasMetrics()
            let canvas = StudioPreviewCanvas(fixture: fixture, zoom: 1, metrics: metrics)
                .preferredColorScheme(appearance == "light" ? .light : .dark)
            let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.borderless], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.appearance = NSApp.appearance
            window.contentView = NSHostingView(rootView: canvas)
            window.center(); window.makeKeyAndOrderFront(nil)
            try? await Task.sleep(for: .milliseconds(350))
            await waitForWeb(fixture)
            let frame = metrics.contentFrame
            let bounds = CGRect(origin: .zero, size: metrics.viewport).insetBy(dx: -1, dy: -1)
            let valid = metrics.nativeSize.width > 0 && metrics.nativeSize.height > 0 && frame.width > 0 && bounds.contains(frame)
            let row: [String: Any] = ["surface": fixture.surface.id, "state": fixture.state, "appearance": appearance,
                "viewport": name, "nativeWidth": metrics.nativeSize.width, "nativeHeight": metrics.nativeSize.height,
                "x": frame.minX, "y": frame.minY, "width": frame.width, "height": frame.height, "contained": valid]
            let data = try! JSONSerialization.data(withJSONObject: row, options: [.sortedKeys])
            print("STUDIO_LAYOUT|" + String(decoding: data, as: UTF8.self)); fflush(stdout)
            guard valid else { print("STUDIO_CAPTURE_FAILED|clipped-canvas"); fflush(stdout); exit(1) }
            // Known regression: catalog said 640, while these production sheets are taller.
            let minimumHeights: [String: Double] = ["edit-note": 680, "edit-card": 680, "edit-identity": 680, "edit-login": 720, "edit-database": 700, "edit-ssh": 660]
            if let minimum = minimumHeights[fixture.surface.id], metrics.nativeSize.height < minimum {
                print("STUDIO_CAPTURE_FAILED|cropped-production-sheet"); fflush(stdout); exit(1)
            }
            await MacDemo.captureNative(window, "canvas-\(fixture.surface.id)-\(fixture.state)-\(appearance)-\(name)")
            window.close()
        }
    }

}
