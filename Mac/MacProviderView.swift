import SwiftUI
import DesignKit
import VaultCore

/// The sheet macOS shows for a password, code or passkey request: the browser request window's
/// layout on DesignKit. Centred header, the unlock form or the matching accounts, Cancel at the foot.
struct MacProviderView: View {
    @Environment(\.colorScheme) private var colorScheme
    @Bindable var vault: VaultSession
    let services: [String]
    let assertion: PasskeyRequest?
    let registration: PasskeyRegistrationRequest?
    let code: Bool
    let configuring: Bool
    let requestedID: String?
    var proxy: NativePasskeyProxy? = nil
    let done: () -> Void
    let fill: (VaultItem) -> Void
    let usePasskey: (String) -> Void
    let create: (PasskeySaveChoice?) -> Void
    let cancel: () -> Void
    @State private var password = ""
    @FocusState private var passwordFocused: Bool
    @State private var passkeySave = PasskeySaveAction()
    @State private var attemptedAutomaticFill = false
    @State private var requestContentHeight: CGFloat = 1

    private var maximumPanelHeight: CGFloat {
        #if DEBUG
        if ProcessInfo.processInfo.environment["VAULT_UI_DEMO"] == "1",
           let limit = ProcessInfo.processInfo.environment["VAULT_PROVIDER_MAX_HEIGHT"].flatMap(Double.init) {
            return CGFloat(limit)
        }
        #endif
        return max(320, (NSScreen.main?.visibleFrame.height ?? 800) - 40)
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                requestContent
                    .fixedSize(horizontal: false, vertical: true)
                    .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { requestContentHeight = $0 }
            }
            .frame(height: min(requestContentHeight, maximumPanelHeight - 120))
            footer.padding(.top, 20)
        }
        .padding(.horizontal, 24)
        .padding(.top, 32)
        .padding(.bottom, 20)
        .frame(width: 420)
        .kitAppearance()
        .kitFrosted(state: .active)
        .onChange(of: vault.isUnlocked && !vault.isUnlocking, initial: true) { _, ready in
            guard ready, proxy?.ready != true, !configuring, registration == nil else { return }
            if assertion == nil, !attemptedAutomaticFill,
               let item = RecentPasswordSelection.continuation(in: matches, services: services, oneTimeCode: code) {
                attemptedAutomaticFill = true
                fill(item)
                return
            }
            if let assertion {
                Task { await vault.loadPasskeys(for: assertion) }
            }
        }
        .privacySensitive()
    }

    private var requestContent: some View {
        VStack(spacing: 0) {
            header
            content.padding(.top, 20)
            if let error = vault.error {
                KitGroup { KitNotice(error, tone: .error) }.padding(.top, 12)
            }
        }
    }

    // MARK: Header

    private var host: String {
        if let registration { return registration.rpID }
        if let assertion { return assertion.rpID }
        guard let service = services.first else { return "this website" }
        return URLComponents(string: service)?.host ?? service
    }

    private var header: some View {
        VStack(spacing: 0) {
            KitBrandMark(.vault, size: 40).frame(height: 40).padding(.bottom, 12)
            Text(verbatim: title).font(.kitHeading).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
            if let subtitle {
                Text(verbatim: subtitle).font(.kitDetail).foregroundStyle(.secondary)
                    .multilineTextAlignment(.center).lineLimit(2).padding(.top, 4)
            }
        }
        .frame(maxWidth: .infinity)
    }

    private var title: String {
        if proxy?.checking == true { return "Opening Vault" }
        if proxy?.failed == true { return "Passkey unavailable" }
        if proxy?.ready == true { return registration == nil ? "Sign in to \(host)" : "Create a passkey" }
        if vault.cache == nil { return "Vault is not set up" }
        if !vault.isUnlocked { return vault.busy ? "Unlocking Vault" : "Unlock Vault" }
        if configuring { return "Vault is ready" }
        if registration != nil { return "Create a passkey" }
        if code { return "Verification code for \(host)" }
        return "Sign in to \(host)"
    }

    private var subtitle: String? {
        if proxy?.checking == true { return "For \(host)" }
        if proxy?.failed == true { return host }
        if proxy?.ready == true { return registration == nil ? "Choose a passkey" : "Choose where Vault saves it" }
        if vault.cache == nil || configuring { return nil }
        if !vault.isUnlocked { return registration != nil ? "To save a passkey for \(host)" : "To fill \(host)" }
        if registration != nil { return "Choose where Vault saves it" }
        if assertion != nil { return vault.passkeys.isEmpty ? nil : "Choose a passkey" }
        return matches.isEmpty ? nil : "Choose a login"
    }

    // MARK: Content

    @ViewBuilder private var content: some View {
        if proxy?.checking == true {
            spinner
        } else if proxy?.failed == true {
            KitGroup { KitNotice("This passkey request could not finish. Cancel and try again.", tone: .error) }
        } else if let proxy, proxy.ready {
            if proxy.busy { spinner }
            else if let registration {
                PasskeySaveView(vault: vault, request: registration, save: create, action: passkeySave,
                    providerDestinations: proxy.response?.destinations ?? [], providerReady: true)
                    .font(.kitBody)
                    .background(Color.kitSurface, in: RoundedRectangle(cornerRadius: Kit.Radius.row + 4))
                    .overlay(RoundedRectangle(cornerRadius: Kit.Radius.row + 4).strokeBorder(Color.kitSeparator, lineWidth: 0.5))
            } else {
                let candidates = proxy.response?.candidates ?? []
                if candidates.isEmpty { note("No passkey for this website.") }
                else {
                    BrowserRequestList(count: candidates.count) {
                        ForEach(candidates, id: \.id) { key in
                            BrowserRequestRow(item: nil, server: nil, title: key.title, detail: key.username) { usePasskey(key.id) }
                        }
                    }
                }
            }
        } else if vault.cache == nil {
            note("Open Vault on this Mac, sign in and sync, then try again.")
        } else if !vault.isUnlocked {
            if vault.busy { spinner } else { unlockForm }
        } else if configuring {
            note("Vault fills passwords, verification codes and passkeys.")
        } else if let registration {
            if vault.busy { spinner } else {
                PasskeySaveView(vault: vault, request: registration, save: create, action: passkeySave)
                    .font(.kitBody)
                    .background(Color.kitSurface, in: RoundedRectangle(cornerRadius: Kit.Radius.row + 4, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: Kit.Radius.row + 4, style: .continuous)
                        .strokeBorder(Color.kitSeparator, lineWidth: 0.5))
            }
        } else if assertion != nil {
            if vault.busy { spinner }
            else if vault.passkeys.isEmpty { note("No passkey for this website.") }
            else {
                BrowserRequestList(count: vault.passkeys.count) {
                    ForEach(vault.passkeys) { key in
                        BrowserRequestRow(item: vault.items.first { $0.id == key.info.cipherId }, server: vault.cache?.server,
                                          title: key.title, detail: key.info.userNameForUi ?? "") { usePasskey(key.id) }
                    }
                }
            }
        } else if matches.isEmpty {
            note(code ? "No verification code for this website." : "No matching login. Add this website to the entry in Vault, sync, and try again.")
        } else {
            VStack(alignment: .leading, spacing: 12) {
                if !groups.exact.isEmpty { section("This website", groups.exact) }
                if !groups.related.isEmpty { section("Related websites", groups.related) }
            }
        }
    }

    private var unlockForm: some View {
        VStack(spacing: 10) {
            MasterPasswordField(password: $password, focus: $passwordFocused, onSubmit: unlock)
            if vault.biometricEnabled {
                Button { Task { await vault.unlock() } } label: {
                    HStack(spacing: 5) {
                        KitIconImage(.touchID, size: 12)
                        Text("Unlock with Touch ID")
                    }
                }
                .buttonStyle(.plain).font(.kitDetail).foregroundStyle(.secondary)
            }
        }
        .onAppear { passwordFocused = true }
    }

    private var spinner: some View {
        ProgressView().controlSize(.small)
            .colorMultiply(colorScheme == .dark ? .white : .black)
            .frame(height: Kit.prominentHeight)
    }

    private func note(_ text: String) -> some View {
        Text(verbatim: text).font(.kitLabel).foregroundStyle(.secondary).multilineTextAlignment(.center)
            .fixedSize(horizontal: false, vertical: true).frame(maxWidth: 300)
    }

    private func section(_ title: String, _ items: [VaultItem]) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.kitSection).foregroundStyle(.secondary).padding(.leading, Kit.rowInset)
            BrowserRequestList(count: items.count) {
                ForEach(items) { item in
                    BrowserRequestRow(item: item, server: vault.cache?.server, title: item.name,
                                      detail: code ? "Verification code" : item.username ?? "") { fill(item) }
                }
            }
        }
    }

    // MARK: Footer

    private var footer: some View {
        HStack(spacing: 8) {
            Button("Cancel", action: cancel).buttonStyle(.kitSecondary).keyboardShortcut(.cancelAction)
            if configuring {
                Button("Done", action: done).buttonStyle(.kitPrimary).keyboardShortcut(.defaultAction)
            } else if registration != nil, (proxy?.ready == true ? proxy?.busy == false : vault.isUnlocked && !vault.busy) {
                Button(passkeySave.title) { passkeySave.perform() }
                    .buttonStyle(.kitPrimary).keyboardShortcut(.defaultAction).disabled(!passkeySave.enabled)
            }
        }
        .frame(maxWidth: .infinity)
    }

    // MARK: Matches

    private var groups: LoginMatchGroups {
        LoginMatchGroups(items: matches, services: services, preferredID: WebsiteLoginPreference.preferredID(services: services))
    }
    private var matches: [VaultItem] {
        vault.items.filter { $0.isLogin && $0.canViewSecrets && !$0.requiresMasterPassword &&
            (requestedID == nil || $0.id.lowercased() == requestedID?.lowercased()) &&
            (code ? !($0.totp ?? "").isEmpty : ($0.username != nil && $0.password != nil)) &&
            DomainMatcher.matches($0, services: services) }
    }
    private func unlock() {
        guard !password.isEmpty else { return }
        let value = password; password = ""
        Task { await vault.unlock(password: value) }
    }
}
