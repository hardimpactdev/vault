import SwiftUI
import AppKit
import DesignKit
import VaultCore

/// Settings as a page in the main window, as in other native Mac apps: the title at the left, the groups in a
/// centred column.
struct MacSettingsPage: View {
    @Bindable var vault: VaultSession
    @Bindable var coordinator: MacVaultCoordinator
    @State private var confirmSignOut = false
    #if VAULT_STUDIO
    @State private var launchAtLogin = MacLaunchAtLogin()
    @State private var sshAgent = MacSSHAgent()
    #else
    @State private var launchAtLogin = MacLaunchAtLogin.shared
    @State private var sshAgent = MacSSHAgent.shared
    #endif
    @State private var copiedSSH = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) { content }
                .frame(maxWidth: Kit.readableWidth, alignment: .leading)
                .frame(maxWidth: .infinity)
                .padding(.horizontal, Kit.columnMargin)
                .padding(.top, Kit.columnMargin)
                .padding(.bottom, 28)
        }
        .scrollIndicators(.never)
        .kitBottomFade()
        .kitTopBar {
            HStack {
                Text("Settings").font(.kitTitle)
                Spacer()
            }
            .padding(.leading, Kit.columnContent)
            .padding(.trailing, Kit.columnMargin)
            .frame(height: Kit.containerBarHeight)
        }
        .background(Color.kitContent)
        .disabled(vault.busy)
        .onAppear { launchAtLogin.refresh() }
        .onDisappear { ConnectedAppRegistry.shared.closePairing() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            launchAtLogin.refresh()
        }
        .confirmationDialog("Sign out and remove this Mac's copy of your vault?", isPresented: $confirmSignOut, titleVisibility: .visible) {
            Button("Sign Out", role: .destructive) { Task { await coordinator.signOut() } }
        } message: {
            Text("You need your server, email and master password to sign in again.")
        }
        .task(id: copiedSSH) {
            guard copiedSSH else { return }
            try? await Task.sleep(for: .seconds(1.6))
            copiedSSH = false
        }
    }

    @ViewBuilder private var content: some View {
        if let error = vault.error {
            KitGroup { KitNotice(error, tone: .error) }
        }

        if let update = coordinator.updateWatcher.availableUpdate {
            let disabled = coordinator.isBusyForUpdate || coordinator.updateWatcher.isRelaunching
            KitGroup("Update", footer: "A new version of Vault is installed on this Mac. Restart when you’re ready to switch to it.") {
                KitRow("Update ready", detail: update.detailLabel) {
                    Button(coordinator.updateWatcher.isRelaunching ? "Restarting…" : "Restart Vault") {
                        coordinator.restartForUpdate()
                    }
                    .buttonStyle(.kitPrimary)
                    .disabled(disabled)
                }
                if let error = coordinator.updateWatcher.relaunchError {
                    KitNotice(error, tone: .error)
                }
            }
        } else if let error = coordinator.updateWatcher.relaunchError {
            KitGroup("Update") { KitNotice(error, tone: .error) }
        }

        KitGroup("Unlock", footer: "The timer counts inactivity in Vault and explicit browser filling actions. Closing the window locks Vault; the SSH agent stays available until you quit. Vault also locks when you lock your Mac or put it to sleep.") {
            KitRow("Unlock with Touch ID") {
                KitSwitch("Unlock with Touch ID", isOn: Binding(
                    get: { vault.biometricEnabled },
                    set: { on in
                        if on { Task { await vault.enableBiometrics() } } else { vault.disableBiometrics() }
                    }))
            }
            KitRow("Lock Vault") {
                KitPicker(selection: $coordinator.policy, options: MacLockPolicy.allCases.map { ($0, $0.title) })
            }
        }

        WebsiteIconSettings()
        ConnectedAppsSettingsGroup(registry: .shared, vault: vault)
        KitGroup("SSH agent", footer: "Approving an SSH signature lets the same SSH client use that key for 1 minute. During that minute, signatures on this Mac need no Touch ID, and forwarded ones wait 5 seconds so you can cancel them. End it from the menu bar at any time; locking ends it too. A client that Vault cannot verify needs approval every time. For forwarded requests, the remote command and destination are unavailable. Unlocking only makes the key list available. Locking clears the agent's keys; quitting stops the agent.") {
            KitRow("Use Vault for SSH", detail: sshAgent.status) {
                KitSwitch("Use Vault for SSH", isOn: Binding(get: { sshAgent.enabled }, set: { sshAgent.setEnabled($0) }))
            }
            if sshAgent.enabled {
                KitRow("SSH configuration", detail: "IdentityAgent for ~/.ssh/config") {
                    Button(copiedSSH ? "Copied" : "Copy") {
                        MacClipboard.copy(sshAgent.configuration, lifetime: 120)
                        copiedSSH = true
                    }
                    .buttonStyle(.kit)
                }
            }
        }

        RecentAccessSettingsGroup(history: .shared)

        KitGroup("Browsers", footer: "Codes are suggested above the keyboard in other apps and browsers.") {
            KitRow("Verification-code suggestions", detail: vault.autoFillIndexStatus) {
                Button("Refresh") { Task { await vault.refreshCodeSuggestions() } }.buttonStyle(.kit)
            }
        }

        KitGroup("Startup", footer: "Vault starts locked in the background, ready for SSH and browser requests.") {
            KitRow("Open at login") {
                KitSwitch("Open at login", isOn: Binding(get: { launchAtLogin.enabled }, set: { launchAtLogin.setEnabled($0) }))
            }
            if launchAtLogin.status == .requiresApproval {
                KitRow("Needs approval", detail: "Allow Vault in System Settings › General › Login Items") {
                    Button("Open Login Items") { launchAtLogin.openSettings() }.buttonStyle(.kit)
                }
            }
        }
        if let error = launchAtLogin.error { KitGroup { KitNotice(error, tone: .error) } }

        KitGroup("Account") {
            KitRow("Server") { KitValue(vault.cache?.server ?? "") }
            KitRow("Email") { KitValue(vault.cache?.email ?? "") }
            KitRow("Sync") { KitValue(vault.liveSyncConnected ? "Live" : vault.isUnlocked ? "Periodic" : "Paused") }
            if let synced = vault.lastSyncCheck ?? vault.cache?.syncedAt {
                KitRow("Last sync") { KitValue(Kit.ago(synced).capitalizedFirst) }
            }
            KitRow("This Mac", detail: "Signing out removes this Mac's copy of your vault") {
                Button("Sign Out", role: .destructive) { confirmSignOut = true }.buttonStyle(.kit)
            }
        }

        OpenSourceLicensesRow()

    }

}

struct RecentAccessSettingsGroup: View {
    let history: AccessHistory
    @State private var showsAllAccess = false

    private static func requests(_ count: Int, _ prefix: String = "") -> String {
        "\(count) \(prefix)\(count == 1 ? "request" : "requests")"
    }

    /// Unlocks, credential releases and SSH requests, newest first.
    var body: some View {
        let entries = history.entries
        KitGroup("Recent access", footer: entries.isEmpty ? nil
                 : "Vault keeps the last \(AccessHistory.limit) requests on this Mac. It does not store hosts, key names or websites.") {
            if entries.isEmpty {
                KitRow("No requests yet", detail: "Unlocks and requests for credentials or SSH keys appear here.") { EmptyView() }
            } else {
                ForEach(entries.prefix(showsAllAccess ? AccessHistory.limit : 6)) { entry in
                    HStack(spacing: 12) {
                        AccessRequesterIcon(requester: entry.requester, size: 26, badge: false)
                        KitRowText(entry.name, detail: entry.detail)
                        Spacer(minLength: 8)
                        KitValue(Kit.ago(entry.date).capitalizedFirst)
                    }
                    .padding(.horizontal, Kit.rowInset)
                    .padding(.vertical, 12)
                    .frame(minHeight: Kit.rowHeight)
                }
                KitRow(entries.count > 6 && !showsAllAccess ? Self.requests(entries.count - 6, "earlier ") : Self.requests(entries.count)) {
                    HStack(spacing: 8) {
                        if entries.count > 6 {
                            Button(showsAllAccess ? "Show fewer" : "Show all") { showsAllAccess.toggle() }.buttonStyle(.kit)
                        }
                        Button("Clear") { history.clear(); showsAllAccess = false }.buttonStyle(.kit)
                    }
                }
            }
        }
    }
}

struct ConnectedAppsSettingsGroup: View {
    let registry: ConnectedAppRegistry
    var vault: VaultSession?

    var body: some View {
        KitGroup("Connected apps", footer: "Only Conn can list matching logins and databases or request passkeys. New apps can ask you to choose one item and share it once.") {
            if let error = registry.serviceError { KitNotice(error, tone: .error) }
            ForEach(registry.apps) { app in
                let tier = app.paired ? (app.clientKind == .server ? "Server" : "Standard") : "Trusted browser"
                KitRow(app.displayName, detail: "\(app.signingIdentifier) · Team \(app.teamIdentifier)\n\(tier) · \(app.capabilityDescription)") {
                    HStack(spacing: 12) {
                        if app.paired {
                            Button("Remove", role: .destructive) { registry.remove(app.id) }.buttonStyle(.kit)
                        }
                        KitSwitch("Allow \(app.displayName) to use Vault", isOn: Binding(
                            get: { registry.app(app.id)?.enabled == true },
                            set: { registry.setEnabled($0, for: app.id) }))
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
            }
            if let window = registry.pairingWindow {
                TimelineView(.periodic(from: .now, by: 1)) { _ in
                    let remaining = registry.limits.now().duration(to: window.deadline)
                    let seconds = max(0, (remaining + .milliseconds(999)).components.seconds)
                    KitRow("Waiting for an app · \(seconds)s", detail: "Start pairing in the app or server on this Mac.") {
                        Button("Cancel") { registry.closePairing() }.buttonStyle(.kit)
                    }
                }
            } else {
                KitRow("Pair an app or server", detail: "Allow pairing requests for 60 seconds.") {
                    Button("Add app") {
                        if let vault { registry.openPairing(in: vault) }
                    }.buttonStyle(.kit).disabled(vault?.isUnlocked != true || registry.binding == nil)
                }
            }
        }
        .sheet(isPresented: Binding(get: { registry.pairingController != nil }, set: { shown in
            if !shown { registry.pairingController?.finish() }
        })) {
            if let controller = registry.pairingController, let app = controller.connection.app {
                ConnectedPairingSheet(controller: controller, app: app)
            }
        }
    }
}

struct ConnectedPairingSheet: View {
    let controller: ChromeFillController
    let app: ConnectedApp

    var body: some View {
        KitSheet("Pair a \(app.clientKind == .server ? "server" : "new app")?") {
            KitGroup("Verified by macOS", footer: "The requester supplied the name “\(app.displayName)”. Check the signing identifier and team before you pair.") {
                KitRow("Signing identifier", detail: app.signingIdentifier) { EmptyView() }
                KitRow("Team") { KitValue(app.teamIdentifier) }
                KitRow("Signature") { KitValue(app.allowedCategories.first?.rawValue ?? "") }
            }
            if let approval = controller.activeApproval {
                Text("Verify to pair").font(.kitLabel)
                ApprovalAuthenticationView(approval: approval, focusRevision: controller.passkeyPasswordRevision,
                    clearPassword: { controller.clearPasskeyPassword() },
                    isCurrent: { controller.activeApproval === approval }, accessibilityPrefix: "pair")
                if approval.mode == .biometric {
                    Button("Use master password") { controller.passkeyPassword() }.buttonStyle(.kit)
                }
                Text("Pairing lets this requester ask for one login or database. You choose the item and approve every share.")
                    .font(.kitDetail).foregroundStyle(.secondary)
            } else {
                KitGroup("Permissions") {
                    KitRow("Request one login", detail: "Username, password or one-time code") { EmptyView() }
                    KitRow("Request one database", detail: "Connection details and password, without SSH keys") { EmptyView() }
                    if app.clientKind == .server {
                        KitRow("Request a linked item", detail: "Only when you choose to link it. Each share still needs approval.") { EmptyView() }
                    }
                }
                Text("You choose the item and approve each share in Vault. This does not allow browsing or passkeys.")
                    .font(.kitDetail).foregroundStyle(.secondary)
            }
        } actions: {
            Button("Cancel") { controller.registry.closePairing() }.buttonStyle(.kitSecondary).keyboardShortcut(.cancelAction)
            if let approval = controller.activeApproval, approval.mode == .password {
                Button("Verify and pair") { approval.submitPassword() }
                    .buttonStyle(.kitPrimary).disabled(approval.working || approval.password.isEmpty)
            } else if controller.activeApproval == nil {
                Button("Deny") { controller.finish(outcome: .denied) }.buttonStyle(.kitSecondary)
                Button("Pair") { controller.approvePairing() }.buttonStyle(.kitPrimary)
            }
        }
        .frame(width: 520, height: 620)
        .kitAppearance()
        .vaultPrivate()
    }
}
