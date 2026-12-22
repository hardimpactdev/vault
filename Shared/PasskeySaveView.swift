import SwiftUI
import DesignKit

struct PasskeyDestination: Identifiable, Codable, Sendable {
    let id: String
    let name: String
    let username: String
    let revision: String
    let sessionGeneration: UUID
    var reviewToken: UUID?
    var choice: PasskeySaveChoice {
        .init(reviewed: .init(sessionGeneration: sessionGeneration, itemID: id, revisionDate: revision), reviewToken: reviewToken)
    }
    let hasPasskey: Bool
    let matchesWebsite: Bool
    let preferred: Bool
    /// A visible personal login can be ineligible without disappearing from the chooser.
    let unavailableReason: String?
    var canSave: Bool { unavailableReason == nil }

    static func suggestedID(in destinations: [Self]) -> String? {
        destinations.first(where: { $0.canSave && $0.preferred })?.id
            ?? destinations.first(where: { $0.canSave && $0.matchesWebsite })?.id
    }

    /// Registration supplies an RP domain rather than the original page URL. A saved host
    /// beneath that RP is a destination suggestion only; password fill rules stay unchanged.
    static func matchesRegistration(_ item: VaultItem, rpID: String) -> Bool {
        if DomainMatcher.matches(item, services: ["https://" + rpID]) { return true }
        let rp = rpID.lowercased()
        guard PublicSuffix.baseDomain(rp) != nil else { return false }
        return item.uris.contains { uri in
            guard uri.match == nil || uri.match == .domain || uri.match == .host,
                  let address = uri.uri, let url = URLComponents(string: address),
                  url.scheme?.lowercased() == "https", url.user == nil, url.password == nil,
                  let host = url.host?.lowercased(), host.hasSuffix("." + rp),
                  PublicSuffix.baseDomain(host) == PublicSuffix.baseDomain(rp) else { return false }
            return true
        }
    }

    @MainActor static func list(vault: VaultSession, request: PasskeyRegistrationRequest) -> [Self] {
        guard vault.canReleaseCredentials(), let raw = vault.cache?.sync,
              let root = try? JSONSerialization.jsonObject(with: raw) as? [String: Any],
              let objects = root["ciphers"] as? [[String: Any]] else { return [] }
        let items = Dictionary(vault.items.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return objects.compactMap { object in
            guard let id = object["id"] as? String, let item = items[id], item.isLogin,
                  item.organizationID == nil, item.deletedAt == nil,
                  let bytes = try? JSONSerialization.data(withJSONObject: object),
                  let cipher = try? JSONDecoder().decode(EncryptedCipher.self, from: bytes) else { return nil }
            let credentials = (object["login"] as? [String: Any])?["fido2Credentials"] as? [[String: Any]] ?? []
            let matches = matchesRegistration(item, rpID: request.rpID)
            let reason: String?
            if item.requiresMasterPassword { reason = "Master-password reprompt logins cannot store passkeys." }
            else if !item.canEdit || !vault.hasItemAccess(item) { reason = "This login is not editable." }
            else if (try? PasskeyRegistration.validateTarget(bytes)) == nil {
                reason = cipher.key == nil
                    ? "This older login has data Vault cannot safely upgrade."
                    : "This login cannot safely store a passkey."
            }
            else { reason = nil }
            return Self(id: id, name: item.name, username: item.username ?? "", revision: cipher.revisionDate,
                sessionGeneration: vault.sessionGeneration, reviewToken: vault.itemRevisions[id],
                hasPasskey: !credentials.isEmpty, matchesWebsite: matches,
                preferred: matches && item.username == request.userName && reason == nil,
                unavailableReason: reason)
        }.sorted {
            if $0.matchesWebsite != $1.matchesWebsite { return $0.matchesWebsite }
            if $0.canSave != $1.canSave { return $0.canSave }
            if $0.preferred != $1.preferred { return $0.preferred }
            let order = $0.name.localizedCaseInsensitiveCompare($1.name)
            return order == .orderedSame ? $0.id < $1.id : order == .orderedAscending
        }
    }
}

/// The save button of a `PasskeySaveView`, for a parent that shows it in its own footer.
/// The view keeps the title and state current; `perform()` runs the same action, with the same
/// destination, as the button in the view.
@MainActor @Observable
final class PasskeySaveAction {
    private(set) var title = "Create passkey"
    private(set) var enabled = false
    @ObservationIgnored fileprivate var run: () -> Void = {}
    func perform() { if enabled { run() } }
    fileprivate func update(title: String, enabled: Bool) {
        if self.title != title { self.title = title }
        if self.enabled != enabled { self.enabled = enabled }
    }
}

/// Shared append-only creation controls for Apple providers and desktop browsers.
/// A choice captures the revision shown to the user; a fresh server check must
/// still approve it before appending a credential.
struct PasskeySaveView: View {
    #if VAULT_STUDIO
    static func studioChooser(vault: VaultSession, request: PasskeyRegistrationRequest) -> some View {
        var view = PasskeySaveView(vault: vault, request: request, save: { _ in vault.studioAction("Created demo passkey") })
        view._destinations = State(initialValue: PasskeyDestination.list(vault: vault, request: request))
        view.studioDestinationOnly = true
        return view
    }
    private var studioDestinationOnly = false
    @StudioDismiss private var studioDismiss
    #endif
    let vault: VaultSession
    let request: PasskeyRegistrationRequest
    let save: (PasskeySaveChoice?) -> Void
    /// Set, the parent shows the save button and the view leaves it out.
    var action: PasskeySaveAction? = nil
    /// Metadata from the authenticated desktop provider bridge; no vault keys.
    var providerDestinations: [PasskeyDestination]? = nil
    var providerReady: Bool = false
    @State private var initialized = false
    @State private var destinations: [PasskeyDestination] = []
    @State private var selectedID: String?
    @State private var choosing = false
    @State private var search = ""
    @State private var actionUpdateTask: Task<Void, Never>?
    private var selected: PasskeyDestination? { destinations.first { $0.id == selectedID && $0.canSave } }
    private var actionTitle: String { selected == nil ? "Create passkey" : "Add passkey" }

    var body: some View {
        Group {
            #if VAULT_STUDIO
            if studioDestinationOnly { chooserSheet }
            else if action != nil { dividedRows } else { inlineRows }
            #else
            if action != nil { dividedRows } else { inlineRows }
            #endif
        }
        .onChange(of: actionTitle, initial: true) { updateActionAfterLayout() }
        .onChange(of: canSave) { updateActionAfterLayout() }
        .onAppear {
            action?.run = perform
            guard !initialized else { return }; initialized = true
            destinations = providerDestinations ?? PasskeyDestination.list(vault: vault, request: request)
            selectedID = PasskeyDestination.suggestedID(in: destinations)
        }
        .onDisappear { actionUpdateTask?.cancel() }
        #if DEBUG
        .onReceive(NotificationCenter.default.publisher(for: Notification.Name("VaultDemoOpenPasskeyChooser"))) { _ in
            if ProcessInfo.processInfo.environment["VAULT_UI_DEMO"] == "1" { choosing = true }
        }
        #endif
        .sheet(isPresented: $choosing) { chooserSheet }
    }

    private func closeChooser() {
        choosing = false
        #if VAULT_STUDIO
        if studioDestinationOnly { studioDismiss() }
        #endif
    }

    private func chooseDestination(_ id: String?) {
        selectedID = id; choosing = false
        #if VAULT_STUDIO
        if studioDestinationOnly {
            vault.studioAction(id == nil ? "Selected a new demo login" : "Selected demo passkey destination")
            studioDismiss()
        }
        #endif
    }

    private var visibleDestinations: [PasskeyDestination] {
        destinations.filter { search.isEmpty || $0.name.localizedCaseInsensitiveContains(search) ||
            $0.username.localizedCaseInsensitiveContains(search) }
    }

    @ViewBuilder private var chooserSheet: some View {
        #if os(macOS)
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Save passkey to").font(.headline)
                Spacer()
                Button("Cancel") { closeChooser() }.keyboardShortcut(.cancelAction)
            }
            TextField("Search logins", text: $search).textFieldStyle(.roundedBorder)
            Divider()
            Button("Save as new login") { chooseDestination(nil) }
                .buttonStyle(.plain).padding(.vertical, 8)
            if visibleDestinations.count > 4 {
                ScrollView { macChooserSections }.frame(height: 320)
            } else { macChooserSections }
            Text("Only editable personal logins can store passkeys.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .padding(20)
        .frame(width: 380)
        #else
        NavigationStack {
            List {
                Button("Save as new login") { chooseDestination(nil) }
                Section("This website") { rows(visibleDestinations.filter(\.matchesWebsite)) }
                Section("Other logins") { rows(visibleDestinations.filter { !$0.matchesWebsite }) }
                if visibleDestinations.isEmpty { Text("No personal logins found.").foregroundStyle(.secondary) }
                Text("Only editable personal logins can store passkeys.").font(.caption).foregroundStyle(.secondary)
            }
            .searchable(text: $search, prompt: "Search logins")
            .navigationTitle("Save passkey to")
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { closeChooser() } } }
        }
        #endif
    }

    #if os(macOS)
    private var macChooserSections: some View {
        VStack(alignment: .leading, spacing: 0) {
            let matching = visibleDestinations.filter(\.matchesWebsite)
            let other = visibleDestinations.filter { !$0.matchesWebsite }
            if !matching.isEmpty { macChooserSection("This website", entries: matching) }
            if !other.isEmpty { macChooserSection("Other logins", entries: other) }
            if visibleDestinations.isEmpty {
                Text("No personal logins found.").foregroundStyle(.secondary).padding(.vertical, 12)
            }
        }
    }

    private func macChooserSection(_ title: String, entries: [PasskeyDestination]) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(title).font(.kitSection).foregroundStyle(.secondary).padding(.top, 12).padding(.bottom, 4)
            rows(entries)
        }
    }
    #endif

    /// The browser window's container: one row each, separated by hairlines like the app's groups.
    private var dividedRows: some View {
        VStack(spacing: 0) {
            divided { HStack { Text("Website"); Spacer(); Text(verbatim: request.rpID).foregroundStyle(.secondary).lineLimit(1) } }
            hairline
            divided { HStack { Text("Account"); Spacer(); Text(verbatim: request.userName).foregroundStyle(.secondary).lineLimit(1) } }
            hairline
            destinationChoices
        }
    }
    private func divided<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
        content().padding(.horizontal, 12).padding(.vertical, 12).frame(minHeight: 44)
    }
    private var hairline: some View { Rectangle().fill(Color.primary.opacity(0.08)).frame(height: 0.5) }

    #if os(iOS)
    /// The rows of an iOS group ("Create passkey" in AutoFill): every row, the link and the button
    /// start at the group's row inset, separated by the group's hairlines.
    private var inlineRows: some View {
        VStack(alignment: .leading, spacing: 0) {
            KitRow("Website") { KitValue(request.rpID).lineLimit(1) }
            rowSeparator
            KitRow("Account") { KitValue(request.userName).lineLimit(1) }
            rowSeparator
            destinationChoices
            rowSeparator
            Button(action: perform) { Text(actionTitle).frame(maxWidth: .infinity) }
                .buttonStyle(.kitPrimary).disabled(!canSave)
                .padding(.horizontal, Kit.rowInset).padding(.vertical, 12)
        }
        .font(.kitBody)
    }
    private var rowSeparator: some View {
        Rectangle().fill(Color.kitSeparator).frame(height: 0.5).padding(.leading, Kit.rowInset)
    }
    #else
    private var inlineRows: some View {
        VStack(alignment: .leading, spacing: 12) {
            LabeledContent("Website") { Text(verbatim: request.rpID) }
            LabeledContent("Account") { Text(verbatim: request.userName) }
            destinationChoices
            if action == nil {
                Button(actionTitle, action: perform).buttonStyle(PasskeySaveButtonStyle()).disabled(!canSave)
            }
        }.frame(maxWidth: 480).frame(maxWidth: .infinity)
    }
    #endif
    private var canSave: Bool { initialized && (providerDestinations != nil ? providerReady : vault.isUnlocked && !vault.busy && !vault.registrationNeedsReview) && !(selectedID != nil && selected == nil) }
    private func updateActionAfterLayout() {
        actionUpdateTask?.cancel()
        actionUpdateTask = Task { @MainActor in
            await Task.yield()
            guard !Task.isCancelled else { return }
            action?.update(title: actionTitle, enabled: canSave)
        }
    }

    private var destinationChoices: some View {
        VStack(alignment: .leading, spacing: 0) {
            let matches = destinations.filter { ($0.matchesWebsite && $0.canSave) || $0.id == selectedID }
            if matches.count > 5 {
                ScrollView { VStack(spacing: 0) { rows(matches, inGroup: true) } }.frame(height: 290)
            } else { rows(matches, inGroup: true) }
            Button { selectedID = nil } label: {
                HStack {
                    KitIconImage(selectedID == nil ? .check : .plus, size: 16).destinationIcon()
                    Text("Save as new login")
                    Spacer()
                }.destinationRow(true).contentShape(Rectangle())
            }.destinationRowStyle(true).accessibilityAddTraits(selectedID == nil ? .isSelected : [])
            #if os(iOS)
            rowSeparator
            Button {
                destinations = providerDestinations ?? PasskeyDestination.list(vault: vault, request: request); choosing = true
            } label: {
                Text("Choose another login…").font(.kitDetail).foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, Kit.rowInset).padding(.vertical, 12)
                    .contentShape(Rectangle())
            }.buttonStyle(KitRowButtonStyle())
            #else
            Button("Choose another login…") {
                destinations = providerDestinations ?? PasskeyDestination.list(vault: vault, request: request); choosing = true
            }.buttonStyle(.plain).font(.kitDetail).foregroundStyle(.secondary).padding(12)
            #endif
        }
    }

    private func perform() {
        guard canSave else { return }
        guard let selected else { if selectedID == nil { save(nil) }; return }
        save(selected.choice)
    }

    /// `inGroup`: in the iOS group each destination is a group row, with the group's hairline under it.
    /// The chooser's list keeps its own rows.
    private func rows(_ entries: [PasskeyDestination], inGroup: Bool = false) -> some View {
        ForEach(entries) { entry in
            VStack(alignment: .leading, spacing: 0) {
            Button { chooseDestination(entry.id) } label: {
                HStack {
                    KitIconImage(entry.id == selectedID ? .check : .key, size: 16).destinationIcon()
                    VStack(alignment: .leading) {
                        Text("Add to \(entry.name)")
                        if !entry.username.isEmpty {
                            Text(verbatim: entry.username).font(.caption).foregroundStyle(.secondary)
                        }
                        if let reason = entry.unavailableReason {
                            Text(verbatim: reason).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                }.destinationRow(inGroup).contentShape(Rectangle())
            }.destinationRowStyle(inGroup).disabled(!entry.canSave)
                .accessibilityAddTraits(entry.id == selectedID ? .isSelected : [])
            #if os(iOS)
            if inGroup { rowSeparator }
            #endif
            }
        }
    }
}


private extension View {
    /// One icon column on iOS, so destination titles start at the same x whatever the glyph.
    @ViewBuilder func destinationIcon() -> some View {
        #if os(iOS)
        frame(width: 20)
        #else
        self
        #endif
    }
    /// A destination row: in the iOS group, the group's row inset and row height; elsewhere unchanged.
    @ViewBuilder func destinationRow(_ inGroup: Bool) -> some View {
        #if os(iOS)
        if inGroup { padding(.horizontal, Kit.rowInset).padding(.vertical, 8).frame(minHeight: Kit.rowHeight) }
        else { padding(12) }
        #else
        padding(12)
        #endif
    }
    @ViewBuilder func destinationRowStyle(_ inGroup: Bool) -> some View {
        #if os(iOS)
        if inGroup { buttonStyle(KitRowButtonStyle()) } else { buttonStyle(.plain) }
        #else
        buttonStyle(.plain)
        #endif
    }
}

#if os(macOS)
private struct PasskeySaveButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        // Ink on the background colour, so it reads in light and dark appearance.
        configuration.label.foregroundStyle(.background)
            .padding(.horizontal, 16).padding(.vertical, 8)
            .background(Color.primary.opacity(configuration.isPressed ? 0.8 : 1), in: Capsule())
            .opacity(enabled ? 1 : 0.45)
    }
}
#endif
