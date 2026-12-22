import SwiftUI
import AppKit
import DesignKit

@main
enum StudioEntryPoint {
    @MainActor static func main() {
        // Set before SwiftUI, static coordinators or fixture views can initialize.
        setenv("VAULT_UI_DEMO", "1", 1)
        unsetenv("VAULT_UI_SNAPSHOTS")
        unsetenv("VAULT_BRIDGE_DEMO")
        NSApplication.shared.setActivationPolicy(.regular)
        if StudioInteractionChecks.runIfRequested() { return }
        if StudioCapture.runIfRequested() { return }
        VaultStudioApp.main()
    }
}

struct VaultStudioApp: App {
    @NSApplicationDelegateAdaptor(StudioDelegate.self) private var delegate
    var body: some Scene {
        Window("Vault Studio", id: "studio") {
            StudioWindow().frame(minWidth: 1050, minHeight: 700)
        }
        .defaultSize(width: 1440, height: 900)
        .windowStyle(.hiddenTitleBar)
        .restorationBehavior(.disabled)
    }
}

final class StudioDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) { NSApp.activate(ignoringOtherApps: true) }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

struct StudioWindow: View {
    @State private var selection: String? = "chrome-passkey"
    @AppStorage("studio.selectedSurface") private var storedSelection = "chrome-passkey"
    @State private var search = ""
    @State private var platform = "All platforms"
    @State private var component = "All components"
    @AppStorage("studio.appearance") private var appearance = "dark"
    private var entries: [StudioSurface] {
        StudioCatalog.surfaces.filter {
            $0.matches(search) && (platform == "All platforms" || $0.platforms.contains(platform)) &&
                (component == "All components" || $0.components.contains(component))
        }
    }
    private var selected: StudioSurface? { entries.first { $0.id == selection } ?? entries.first }

    var body: some View {
        NavigationSplitView {
            VStack(alignment: .leading, spacing: 0) {
                VStack(alignment: .leading, spacing: 5) {
                    Text("Vault Studio").font(.kitHeading)
                    Text("\(StudioCatalog.surfaces.count) surfaces · \(StudioCatalog.stateCount) states")
                        .font(.kitDetail).foregroundStyle(.secondary)
                }.padding(20).padding(.top, 22)
                TextField("Find a screen or component", text: $search).textFieldStyle(.roundedBorder).padding(.horizontal, 16)
                List(selection: $selection) {
                    ForEach(StudioCatalog.groups, id: \.self) { group in
                        let rows = entries.filter { $0.group == group }
                        if !rows.isEmpty {
                            Section(group) {
                                ForEach(rows) { entry in
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(entry.title).font(.kitBody)
                                        Text("\(entry.states.count) states · \(entry.platforms.joined(separator: ", "))")
                                            .font(.kitDetail).foregroundStyle(.secondary)
                                    }.padding(.vertical, 3).tag(entry.id)
                                }
                            }
                        }
                    }
                }.listStyle(.sidebar)
                if entries.isEmpty {
                    Text("No matching surfaces").font(.kitDetail).foregroundStyle(.secondary).padding(16)
                }
                Text("Public demo data").font(.kitDetail).foregroundStyle(.secondary).padding(16)
            }
            .navigationSplitViewColumnWidth(min: 230, ideal: 260, max: 310)
        } detail: {
            if let selected {
                StudioDetail(surface: selected, appearance: appearance).id(selected.id)
            } else { ContentUnavailableView.search(text: search) }
        }
        .toolbar {
            ToolbarItemGroup {
                Picker("Platform", selection: $platform) {
                    ForEach(["All platforms", "Mac", "iPhone", "iPad", "Extension"], id: \.self) { Text($0) }
                }.frame(width: 140)
                Picker("Component uses", selection: $component) {
                    Text("All components").tag("All components")
                    ForEach(StudioCatalog.components, id: \.self) { Text($0).tag($0) }
                }.frame(width: 180)
                Picker("Appearance", selection: $appearance) {
                    Text("Light").tag("light")
                    Text("Dark").tag("dark")
                }.pickerStyle(.segmented).frame(width: 110)
            }
        }
        .preferredColorScheme(appearance == "light" ? .light : .dark)
        .kitAppearance()
        .onAppear { selection = storedSelection }
        .onChange(of: selection) { _, value in if let value { storedSelection = value } }
        .onChange(of: entries.map(\.id)) { _, ids in
            if selection == nil || !ids.contains(selection!) { selection = ids.first }
        }
    }
}

struct StudioDetail: View {
    let surface: StudioSurface
    let appearance: String
    @State private var state: String
    @State private var fixture: StudioFixture
    @State private var refresh = UUID()
    @State private var previewWindow: NSWindow?
    @State private var scale = 1.0
    private var native: Bool { surface.platforms.contains("Mac") || surface.platforms.contains("Extension") }

    init(surface: StudioSurface, appearance: String) {
        self.surface = surface; self.appearance = appearance
        let stored = UserDefaults.standard.string(forKey: "studio.state." + surface.id)
        let first = surface.states.first(where: { $0.id == stored })?.id ?? surface.states[0].id
        _state = State(initialValue: first)
        let fixture = StudioFixture(surface: surface, state: first)
        fixture.prepareMac()
        _fixture = State(initialValue: fixture)
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 16) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(surface.title).font(.kitTitle)
                    Text(surface.group).font(.kitDetail).foregroundStyle(.secondary)
                }
                Spacer()
                Picker("State", selection: $state) {
                    ForEach(surface.states) { Text($0.title).tag($0.id) }
                }.frame(maxWidth: 200)
                Button("Reset", systemImage: "arrow.counterclockwise", action: reset)
                    .help("Restore this public fixture")
                Button("Open window", systemImage: "arrow.up.right.square", action: openWindow).disabled(!native)
            }.padding(20)
            Divider()
            HSplitView {
                VStack(spacing: 0) {
                    if native {
                        StudioPreviewCanvas(fixture: fixture, zoom: scale).id(refresh)
                    } else {
                        ContentUnavailableView("Preview on iPhone or iPad", systemImage: "iphone",
                            description: Text("Run the VaultStudioMobile scheme in a simulator. It renders the shipping iOS views with the same catalog and public fixtures."))
                            .padding(32)
                    }
                    HStack {
                        Text(fixture.completed ?? (native ? "Shipping views · interactive demo" : "iOS surface · device preview"))
                        Spacer()
                        if native {
                            Slider(value: $scale, in: 0.5...1.5).frame(width: 90).accessibilityLabel("Preview zoom")
                            Text("\(Int(scale * 100))%").monospacedDigit().frame(width: 40)
                        }
                    }.font(.kitDetail).foregroundStyle(.secondary).padding(16)
                }.frame(minWidth: 420)
                inspector.frame(minWidth: 240, idealWidth: 280, maxWidth: 340)
            }
        }
        .onChange(of: state) { _, value in UserDefaults.standard.set(value, forKey: "studio.state." + surface.id); reset() }
        .onChange(of: appearance) { _, _ in if previewWindow?.isVisible == true { openWindow() } }
        .onDisappear { previewWindow?.close() }
    }

    private var inspector: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                section("When it appears", text: surface.trigger)
                VStack(alignment: .leading, spacing: 8) {
                    Text("Available actions").font(.kitHeading)
                    ForEach(surface.actions, id: \.self) { Text($0).font(.kitBody).foregroundStyle(.secondary) }
                }
                section("Platforms", text: surface.platforms.joined(separator: ", "))
                VStack(alignment: .leading, spacing: 8) {
                    Text("Components used").font(.kitHeading)
                    ForEach(surface.components, id: \.self) { Text($0).font(.kitDetail).textSelection(.enabled) }
                    Text("Use the component filter to find other affected surfaces. Uses are registered in the catalog.")
                        .font(.kitDetail).foregroundStyle(.secondary)
                }
                VStack(alignment: .leading, spacing: 8) {
                    Text("Source files").font(.kitHeading)
                    ForEach(surface.sources, id: \.self) { Text($0).font(.system(size: 11, design: .monospaced)).textSelection(.enabled) }
                }
                if !surface.flow.isEmpty {
                    section("Flow", text: surface.flow.compactMap { id in StudioCatalog.surfaces.first { $0.id == id }?.title }.joined(separator: " → "))
                }
                section("Preview scope", text: "Click controls and edit public demo data. Saves stay in this preview. Reset restores the starting state. Demo password: studio. Authentication and browser transport are simulated.")
            }.padding(20).frame(maxWidth: .infinity, alignment: .leading)
        }.background(Color.kitContent)
    }

    private func section(_ title: String, text: String) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.kitHeading)
            Text(text).font(.kitBody).foregroundStyle(.secondary).textSelection(.enabled)
        }
    }

    private func reset() {
        previewWindow?.close(); previewWindow = nil
        fixture = StudioFixture(surface: surface, state: state)
        fixture.prepareMac()
        refresh = UUID()
    }

    private func openWindow() {
        previewWindow?.close()
        let window = StudioPreviewWindows.make(fixture: fixture, appearance: appearance)
        window.makeKeyAndOrderFront(nil)
        previewWindow = window
    }
}
