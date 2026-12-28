import SwiftUI
import DesignKit
import VaultCore

@main
enum StudioMobileEntryPoint {
    @MainActor static func main() {
        setenv("VAULT_UI_DEMO", "1", 1)
        unsetenv("VAULT_UI_SNAPSHOTS")
        StudioMobileApp.main()
    }
}

struct StudioMobileApp: App {
    var body: some Scene {
        WindowGroup {
            // VAULT_STUDIO_SURFACE and VAULT_STUDIO_STATE open one preview directly, so a simulator
            // screenshot can capture it without driving the catalog. Appearance follows the simulator.
            // It is presented as the catalog presents it: a navigation stack hosted directly as the
            // window root made UIKit assert ("nest wrapped navigation controllers").
            if let fixture = StudioMobileDirect.fixture {
                StudioMobileDirectView(fixture: fixture)
            } else {
                StudioMobileCatalog().kitAppearance()
            }
        }
    }
}

/// Presents the preview once the window is on screen; a cover requested during the first
/// layout is ignored.
struct StudioMobileDirectView: View {
    let fixture: StudioFixture
    @State private var showing = false
    var body: some View {
        Color.kitContent.ignoresSafeArea()
            .fullScreenCover(isPresented: $showing) {
                StudioMobilePreview(fixture: fixture)
                    .modifier(StudioInteraction(fixture: fixture))
                    .environment(\.scenePhase, .active)
                    .kitAppearance()
            }
            .task {
                try? await Task.sleep(for: .milliseconds(500))
                showing = true
            }
    }
}

@MainActor enum StudioMobileDirect {
    static let fixture: StudioFixture? = {
        let environment = ProcessInfo.processInfo.environment
        guard let id = environment["VAULT_STUDIO_SURFACE"],
              let surface = StudioCatalog.surfaces.first(where: { $0.id == id }) else { return nil }
        let state = environment["VAULT_STUDIO_STATE"].flatMap { value in surface.states.first { $0.id == value }?.id }
        return StudioFixture(surface: surface, state: state ?? surface.states[0].id)
    }()
}

struct StudioMobileCatalog: View {
    @State private var search = ""
    @State private var component = "All components"
    private var entries: [StudioSurface] {
        StudioCatalog.surfaces.filter {
            ($0.platforms.contains("iPhone") || $0.platforms.contains("iPad")) && $0.matches(search) &&
                (component == "All components" || $0.components.contains(component))
        }
    }
    var body: some View {
        NavigationStack {
            List {
                Section {
                    Text("Shipping views with public demo data. Choose a surface, then a state.")
                        .foregroundStyle(.secondary)
                    Picker("Component uses", selection: $component) {
                        Text("All components").tag("All components")
                        ForEach(StudioCatalog.components, id: \.self) { Text($0).tag($0) }
                    }
                }
                ForEach(StudioCatalog.groups, id: \.self) { group in
                    let rows = entries.filter { $0.group == group }
                    if !rows.isEmpty {
                        Section(group) {
                            ForEach(rows) { surface in
                                NavigationLink { StudioMobileDetail(surface: surface) } label: {
                                    VStack(alignment: .leading, spacing: 4) {
                                        Text(surface.title)
                                        Text("\(surface.states.count) states").font(.caption).foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("Vault Studio")
            .searchable(text: $search, prompt: "Screen or component")
        }
    }
}

struct StudioMobileDetail: View {
    let surface: StudioSurface
    @State private var state: String
    @State private var appearance = "dark"
    @State private var fixture: StudioFixture?
    @State private var showing = false
    init(surface: StudioSurface) {
        self.surface = surface
        _state = State(initialValue: surface.states[0].id)
    }
    var body: some View {
        List {
            Section("Preview") {
                Picker("State", selection: $state) { ForEach(surface.states) { Text($0.title).tag($0.id) } }
                Picker("Appearance", selection: $appearance) { Text("Light").tag("light"); Text("Dark").tag("dark") }
                    .pickerStyle(.segmented)
                Button("Open preview") {
                    fixture = StudioFixture(surface: surface, state: state)
                    showing = true
                }.accessibilityIdentifier("studio-open-preview")
            }
            Section("When it appears") { Text(surface.trigger) }
            Section("Available actions") { ForEach(surface.actions, id: \.self) { Text($0) } }
            Section("Components used") { ForEach(surface.components, id: \.self) { Text($0).font(.caption.monospaced()) } }
            Section("Source files") { ForEach(surface.sources, id: \.self) { Text($0).font(.caption.monospaced()).textSelection(.enabled) } }
            Section("Preview scope") { Text("Tap controls and edit public demo data. Saves stay in this preview. Reopen restores the selected scenario. Demo password: studio. Authentication is simulated.") }
        }
        .navigationTitle(surface.title)
        .fullScreenCover(isPresented: $showing) {
            if let fixture {
                VStack(spacing: 0) {
                    HStack {
                        Text(fixture.completed ?? surface.title).font(.caption).foregroundStyle(.secondary)
                        Spacer()
                        Button("Done") { showing = false }
                    }.padding(12).background(.bar)
                    StudioMobilePreview(fixture: fixture)
                        .modifier(StudioInteraction(fixture: fixture))
                        .environment(\.scenePhase, .active)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
                .preferredColorScheme(appearance == "light" ? .light : .dark)
                .kitAppearance()
            }
        }
    }
}

struct StudioMobilePreview: View {
    let fixture: StudioFixture
    private var vault: VaultSession { fixture.vault }
    private var assertion: PasskeyRequest { .init(rpID: "github.com", clientDataHash: Data(repeating: 7, count: 32), allowedIDs: []) }
    var body: some View {
        Group {
            switch fixture.surface.id {
            case "signin", "unlock", "library", "detail", "settings", "health", "trash":
                ContentView(vault: vault, selection: fixture.nav.selectedID)
            case "phone-provider":
                AutoFillView(vault: vault, services: ["https://github.com"], oneTimeCode: fixture.state == "codes", requestedRecordID: nil, fill: { _ in fixture.finish("Filled demo credential"); fixture.closed = true }, cancel: { fixture.closed = true })
            case "phone-passkey":
                PasskeyAutoFillView(vault: vault, request: assertion, services: ["https://github.com"], fill: { _ in fixture.finish("Used demo passkey"); fixture.closed = true }, fillPassword: { _ in fixture.finish("Filled demo password"); fixture.closed = true }, cancel: { fixture.closed = true })
            case "phone-create":
                PasskeyRegistrationView(vault: vault, request: VaultDemo.passkeyRequest, create: { _ in fixture.finish("Created demo passkey"); fixture.closed = true }, cancel: { fixture.closed = true })
            case "phone-save":
                PasswordSaveView(vault: vault, request: PasswordSaveRequest(service: "https://github.com", username: "demo@example.com", password: "public-fixture"), save: { _, _ in fixture.finish("Saved demo password"); fixture.closed = true }, cancel: { fixture.closed = true })
            default: fixture.sharedView
            }
        }
    }
}
