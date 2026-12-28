import SwiftUI
import DesignKit
import VaultCore

/// Locked, the whole window is frosted. A returning user unlocks with Touch ID or the master password;
/// without a saved vault, Vault shows only the sign-in form.
struct MacLockScreen: View {
    let vault: VaultSession
    let coordinator: MacVaultCoordinator

    private var returning: Bool {
        vault.hasSavedVault
    }

    var body: some View {
        VStack(spacing: 0) {
            if returning && !coordinator.changingAccount {
                MacUnlock(vault: vault, coordinator: coordinator)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Spacer(minLength: 0)
                MacSignIn(vault: vault).disabled(vault.busy)
                if returning {
                    Button("Cancel", action: coordinator.cancelChangingAccount)
                        .buttonStyle(.plain).font(.kitDetail).foregroundStyle(.secondary).padding(.top, 10)
                        .keyboardShortcut(.cancelAction).disabled(vault.busy)
                }
                Spacer(minLength: 0)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background {
            if returning && !coordinator.changingAccount {
                MacLockBackdrop()
            } else { Color.clear.kitFrosted(state: .active) }
        }
        .onChange(of: vault.busy) { _, _ in coordinator.desktopUnlock.sessionChanged() }
        .onChange(of: AccessRequestPanel.shared.request) { _, _ in coordinator.desktopUnlock.sessionChanged() }
        .onChange(of: vault.isUnlocked) { _, _ in coordinator.desktopUnlock.sessionChanged() }
        .onChange(of: vault.cache?.server) { _, _ in coordinator.desktopUnlock.sessionChanged() }
        .onChange(of: vault.cache?.email) { _, _ in coordinator.desktopUnlock.sessionChanged() }
        .onChange(of: vault.cache?.encryptedKey) { _, _ in coordinator.desktopUnlock.sessionChanged() }
    }
}

private struct MacUnlock: View {
    let vault: VaultSession
    let coordinator: MacVaultCoordinator
    private var owner: DesktopUnlock { coordinator.desktopUnlock }
    @State private var surfaceID = UUID()
    private var usesPassword: Bool { owner.approval?.mode == .password }

    // The prompt is anchored on the window's centre: equal slots above and below
    // the hero keep the fingerprint and the password field in exactly the same
    // place. The title and the link sit the same distance from the hero, so its
    // gap above matches the gap below and nothing moves between states.
    private static let hero: CGFloat = 64
    private static let wing: CGFloat = 60
    private static let gap: CGFloat = 26
    /// The capsule is 40 pt tall inside the 64 pt hero.
    private static let capsuleInset: CGFloat = 12

    var body: some View {
        VStack(spacing: 0) {
            Text("Unlock Vault").font(.kitHeading)
                .padding(.bottom, Self.gap)
                .frame(height: Self.wing, alignment: .bottom)
            if let approval = owner.approval {
                authentication(approval).frame(height: Self.hero)
                ZStack(alignment: .top) {
                    switchLink(approval).frame(height: 18).padding(.top, Self.gap)
                    // The status line overlays the space between the hero and the
                    // link, centred on it, so it never pushes the link down.
                    status(approval).frame(height: 16).padding(.top, statusTop(approval))
                }
                .frame(maxWidth: .infinity)
                .frame(height: Self.wing, alignment: .top)
            } else if owner.waitingForTouchID {
                // A popup or a busy vault holds Touch ID back: the same fingerprint,
                // no evaluation yet. It starts when the block clears.
                TouchIDGlyph(size: Self.hero)
                    .frame(width: Self.hero, height: Self.hero)
                    .accessibilityLabel("Touch ID, waiting")
                    .accessibilityIdentifier("desktop-touch-id-waiting")
                useMasterPassword.frame(height: 18).padding(.top, Self.gap)
                    .frame(maxWidth: .infinity)
                    .frame(height: Self.wing, alignment: .top)
            } else if let error = vault.error {
                VStack(spacing: 14) {
                    errorLine(error)
                    Button("Change account", action: coordinator.startChangingAccount)
                        .buttonStyle(.plain).font(.kitLabel).foregroundStyle(.secondary)
                        .disabled(vault.busy)
                }
                .frame(height: Self.hero + Self.wing, alignment: .top)
            }
        }
        .frame(width: 280)
        .onAppear { owner.surfaceAppeared(id: surfaceID) }
        .onDisappear { owner.surfaceDisappeared(id: surfaceID) }
        .onExitCommand { owner.handleEscape() }
        .onChange(of: owner.approval?.password) { _, _ in owner.sessionChanged() }
    }

    /// Centres the 16 pt status line between the hero's visible edge and the link's text.
    private func statusTop(_ approval: SSHApproval) -> CGFloat {
        let heroEdge = approval.mode == .password ? -Self.capsuleInset : 0
        let linkText = Self.gap + 4
        return ((heroEdge + linkText) / 2 - 8).rounded()
    }

    @ViewBuilder private func status(_ approval: SSHApproval) -> some View {
        if let error = approval.error { errorLine(error) }
        else if approval.working && usesPassword {
            HStack(spacing: 8) {
                ProgressView().controlSize(.mini)
                Text("Unlocking…").font(.kitDetail).foregroundStyle(.secondary)
            }
            .accessibilityElement(children: .combine)
        }
    }

    /// One link, always in the same place: the other way to unlock.
    @ViewBuilder private func switchLink(_ approval: SSHApproval) -> some View {
        if approval.mode == .biometric {
            useMasterPassword
        } else if owner.canUseTouchID {
            Button(action: owner.useTouchID) {
                // The touchid symbol has wider side bearings than the warning icon,
                // so 5 pt gives the same 7.5 pt visible gap as the status line.
                HStack(spacing: 5) {
                    Image(systemName: "touchid")
                    Text("Use Touch ID")
                }
                .accessibilityElement(children: .combine)
            }
            .buttonStyle(.plain).font(.kitLabel).foregroundStyle(.secondary)
            .accessibilityIdentifier("desktop-use-touch-id")
        }
    }

    private var useMasterPassword: some View {
        Button("Use master password", action: owner.requirePassword)
            .buttonStyle(.plain).font(.kitLabel).foregroundStyle(.secondary)
            .accessibilityIdentifier("desktop-use-master-password")
    }

    private func errorLine(_ error: String) -> some View {
        // Keep the common retry short; retain other errors and their full help text.
        let message = error == "Master password could not be verified. Try again."
            ? "Could not verify password. Try again." : error
        return HStack(spacing: 6) {
            KitIconImage(.warning, size: 12)
            Text(message).lineLimit(1)
        }
        .font(.kitDetail)
        .foregroundStyle(Color.kitErrorText)
        .frame(maxWidth: .infinity)
        .help(error)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(error)
    }

    private func authentication(_ approval: SSHApproval) -> some View {
        var view = ApprovalAuthenticationView(approval: approval, focusRevision: owner.passwordFocusRevision,
            clearPassword: { owner.clearPassword() }, isCurrent: { owner.approval === approval },
            startsAuthentication: owner.visible && owner.active,
            authenticationDetached: { owner.authenticationDetached(approval) }, accessibilityPrefix: "desktop", showsError: false, compactSize: 64, unifiedLock: true)
        #if DEBUG
        view.fixtureFingerprint = owner.demoFingerprint
        #endif
        return view
    }
}

/// The prompt emerges from the same frost as the generic window skeleton.
private struct MacLockBackdrop: View {
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    var body: some View {
        GeometryReader { geometry in
            ZStack {
                MacLockedSkeleton(blurRadius: 8, veilOpacity: 0.40)
                if reduceTransparency { Color.kitContent }
                else {
                    RadialGradient(stops: [
                        .init(color: .kitContent.opacity(0.94), location: 0),
                        .init(color: .kitContent.opacity(0.82), location: 0.28),
                        .init(color: .kitContent.opacity(0.34), location: 0.66),
                        .init(color: .clear, location: 1)
                    ], center: .center, startRadius: 0,
                       endRadius: max(geometry.size.width * 0.48, geometry.size.height * 0.68))
                }
            }
        }
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

/// A fixed, decorative layout. It deliberately accepts no session, items, counts,
/// selection or account: even unblurred, these shapes cannot disclose vault data.
struct MacLockedSkeleton: View {
    var blurRadius: CGFloat = 4
    var veilOpacity: Double = 0.32
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    var body: some View {
        KitShell(sidebarWidth: 220) {
            Canvas { context, size in
                // The first sidebar row begins at the same 62 pt as VaultWindow.
                for row in 0..<6 {
                    let y = Kit.barHeight + CGFloat(row) * 35
                    if row == 0 {
                        shape(&context, x: 10, y: y, width: 200, height: 31, opacity: 0.08)
                    }
                    shape(&context, x: 24, y: y + 11, width: row.isMultiple(of: 2) ? 108 : 82, height: 9)
                }
                shape(&context, x: 24, y: size.height - 31, width: 78, height: 9)
            }
        } content: {
            HStack(spacing: 0) {
                Canvas { context, _ in
                    shape(&context, x: Kit.columnContent, y: 24, width: 92, height: 10)
                    for row in 0..<8 {
                        let y = Kit.containerBarHeight + Kit.columnMargin + CGFloat(row) * 54
                        shape(&context, x: Kit.columnContent, y: y + 12, width: 26, height: 26)
                        shape(&context, x: 62, y: y + 13, width: row.isMultiple(of: 2) ? 116 : 92, height: 9)
                        shape(&context, x: 62, y: y + 29, width: 148, height: 7, opacity: 0.11)
                    }
                }
                .frame(width: 300)
                KitColumnDivider()
                Canvas { context, size in
                    shape(&context, x: Kit.columnContent, y: 24, width: 120, height: 10)
                    for group in 0..<3 {
                        let y = Kit.containerBarHeight + Kit.columnMargin + CGFloat(group) * 104
                        shape(&context, x: Kit.columnMargin, y: y,
                              width: max(0, size.width - 2 * Kit.columnMargin), height: 90, opacity: 0.055)
                        for row in 0..<2 {
                            shape(&context, x: Kit.columnContent, y: y + 18 + CGFloat(row) * 38,
                                  width: min(76, max(0, size.width - 48)), height: 8)
                            shape(&context, x: 120, y: y + 18 + CGFloat(row) * 38,
                                  width: max(0, min(136, size.width - 148)), height: 8, opacity: 0.12)
                        }
                    }
                }
            }
        }
        .blur(radius: blurRadius)
        .overlay(Color.kitContent.opacity(reduceTransparency ? 1 : veilOpacity))
        .background(Color.kitContent)
        .clipped()
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }

    private func shape(_ context: inout GraphicsContext, x: CGFloat, y: CGFloat,
                       width: CGFloat, height: CGFloat, opacity: Double = 0.20) {
        let rect = CGRect(x: x, y: y, width: width, height: height)
        context.fill(Path(roundedRect: rect, cornerRadius: min(8, height / 2)),
                     with: .color(Color.kitInk.opacity(opacity)))
    }
}

/// First sign-in: server, email, master password, and the authenticator code when the server asks.
private struct MacSignIn: View {
    let vault: VaultSession
    @State private var server = ""
    @State private var email = ""
    @State private var password = ""
    @State private var code = ""
    @Environment(\.scenePhase) private var phase

    var body: some View {
        VStack(spacing: 0) {
            VaultMarkView(width: 40).padding(.bottom, 14)
            Text("Sign in to Vault").font(.kitTitle)
            Text("Use your Vaultwarden account.").font(.kitDetail).foregroundStyle(.secondary).padding(.top, 2)

            VStack(alignment: .leading, spacing: 12) {
                field("Server") { KitTextField("https://vault.example.com", text: $server) }
                field("Email") { KitTextField("Email address", text: $email) }
                field("Master password") { KitTextField("Master password", text: $password, secure: true).onSubmit(submit) }
                if vault.offersAuthenticatorCode {
                    field("Authenticator code") { KitTextField("Six-digit code", text: $code).onSubmit(submit) }
                }
            }
            .frame(width: 300)
            .padding(.top, 20)

            Button("Sign In", action: submit)
                .buttonStyle(.kitPrimary)
                .keyboardShortcut(.defaultAction)
                .disabled(password.isEmpty || email.isEmpty || server.isEmpty)
                .padding(.top, 20)
            if vault.busy { ProgressView().controlSize(.small).padding(.top, 12) }
            if let error = vault.error {
                KitGroup { KitNotice(error, tone: .error) }
                    .frame(maxWidth: 360).padding(.top, 12)
            } else if vault.needsUnsupportedTwoFactor {
                KitGroup { KitNotice(VaultSession.unsupportedTwoFactorMessage, tone: .warning) }
                    .frame(maxWidth: 360).padding(.top, 12)
            }
        }
        .onChange(of: phase) { _, phase in if phase != .active && !vault.isUnlocking { password = ""; code = "" } }
    }

    private func field<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title).font(.kitLabel).foregroundStyle(.secondary)
            content()
        }
    }

    private func submit() {
        guard !password.isEmpty else { return }
        let submitted = password
        let otp = code
        password = ""
        code = ""
        Task { await vault.login(server: server, email: email, password: submitted, code: otp, provider: 0) }
    }
}
