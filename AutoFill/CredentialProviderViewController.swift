import AuthenticationServices
import SwiftUI
import DesignKit
import VaultCore

@MainActor
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private var session: VaultSession?
    override init(nibName nibNameOrNil: String?, bundle nibBundleOrNil: Bundle?) {
        super.init(nibName: nibNameOrNil, bundle: nibBundleOrNil)
        RecentPasswordSelection.purgeExpired()
    }

    required init?(coder: NSCoder) {
        super.init(coder: coder)
        RecentPasswordSelection.purgeExpired()
    }

    private func mayComplete(_ vault: VaultSession) -> Bool {
        guard session === vault else { return false }
        guard vault.canReleaseCredentials() else {
            extensionContext.cancelRequest(withError: ASExtensionError(.failed))
            return false
        }
        return true
    }

    private var host: UIViewController?
    private var attemptedAutomaticUnlock = false
    private var interfaceVisible = false

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        presentVault(services: serviceIdentifiers.map(\.identifier))
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier], requestParameters: ASPasskeyCredentialRequestParameters) {
        guard requestParameters.extensionInput?.largeBlob == nil, requestParameters.extensionInput?.prf == nil else {
            passkeyUnavailable("This website requests passkey extensions that Vault does not support yet.")
            return
        }
        presentPasskeys(PasskeyRequest(rpID: requestParameters.relyingPartyIdentifier,
            clientDataHash: requestParameters.clientDataHash, allowedIDs: requestParameters.allowedCredentials,
            verification: .init(requestParameters.userVerificationPreference)),
            services: serviceIdentifiers.map(\.identifier))
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        guard let apple = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = apple.credentialIdentity as? ASPasskeyCredentialIdentity else {
            passkeyUnavailable("The website supplied an unsupported registration request."); return
        }
        switch apple.extensionInput {
        case .none: break
        case .registration(let input) where input.prf == nil && input.largeBlob == nil: break
        default:
            passkeyUnavailable("This website requests unsupported passkey extensions."); return
        }
        let request = PasskeyRegistrationRequest(rpID: identity.relyingPartyIdentifier,
            userName: identity.userName, userHandle: identity.userHandle, clientDataHash: apple.clientDataHash,
            algorithms: apple.supportedAlgorithms.map { Int64($0.rawValue) },
            excludedIDs: apple.excludedCredentials?.map(\.credentialID) ?? [],
            verification: .init(apple.userVerificationPreference))
        do { try request.validate() }
        catch { passkeyUnavailable("The website supplied an unsupported registration request."); return }
        session?.lock()
        let vault = VaultSession(updatesAutoFillIndex: false, readScope: .autoFill(recordID: nil))
        session = vault; attemptedAutomaticUnlock = false
        show(AnyView(PasskeyRegistrationView(vault: vault, request: request, create: { [weak self] choice in
            Task { @MainActor in
                guard let self, self.session === vault, vault.isUnlocked else { return }
                var request = request
                request.freshlyVerified = true // The request owns its newly unlocked provider session.
                guard let result = await vault.registerPasskey(request, choice: choice),
                      self.mayComplete(vault) else { return }
                let credential = ASPasskeyRegistrationCredential(relyingParty: request.rpID,
                    clientDataHash: request.clientDataHash, credentialID: result.credentialId,
                    attestationObject: result.attestationObject)
                await self.extensionContext.completeRegistrationRequest(using: credential)
                vault.lock()
            }
        }, cancel: { [weak self] in
            vault.lock()
            self?.extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
        })))
        automaticallyUnlockIfNeeded()
    }

    private func passkeyUnavailable(_ message: String) {
        session?.lock(); session = nil
        show(AnyView(AutoFillScreen(title: "Passkey", cancel: {
            self.extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
        }) {
            AutoFillMessage("Passkey unavailable", detail: message, icon: .alert)
        }))
    }

    private func presentPasskeys(_ request: PasskeyRequest, services: [String]? = nil) {
        do { try request.validate() }
        catch { passkeyUnavailable("The website supplied an unsupported passkey request."); return }
        session?.lock()
        let vault = VaultSession(updatesAutoFillIndex: false, readScope: .autoFill(recordID: nil))
        session = vault; attemptedAutomaticUnlock = false
        show(AnyView(PasskeyAutoFillView(vault: vault, request: request, services: services, fill: { [weak self] id in
            Task { @MainActor in
                guard let self, self.session === vault, vault.isUnlocked else { return }
                var request = request
                request.freshlyVerified = true
                guard let result = await vault.assertPasskey(id: id, request: request),
                      self.mayComplete(vault) else { return }
                let credential = ASPasskeyAssertionCredential(userHandle: result.userHandle,
                    relyingParty: request.rpID, signature: result.signature, clientDataHash: request.clientDataHash,
                    authenticatorData: result.authenticatorData, credentialID: result.credentialId)
                await self.extensionContext.completeAssertionRequest(using: credential)
                vault.lock()
            }
        }, fillPassword: { [weak self] item in
            guard let self, self.session === vault, let services,
                  let item = vault.autoFillLogin(id: item.id, services: services),
                  let username = item.username, let password = item.password else { return }
            guard self.mayComplete(vault) else { return }
            RecentPasswordSelection.remember(item.id, services: services)
            WebsiteLoginPreference.remember(item.id, services: services)
            self.extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: username, password: password))
            vault.lock()
        }, cancel: { [weak self] in
            vault.lock()
            self?.extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
        })))
        automaticallyUnlockIfNeeded()
    }

    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        presentVault(services: serviceIdentifiers.map(\.identifier), oneTimeCode: true)
    }

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        RecentPasswordSelection.purgeExpired()
        extensionContext.cancelRequest(withError: ASExtensionError(.userInteractionRequired))
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        if credentialRequest.type == .passkeyAssertion,
           let passkey = credentialRequest as? ASPasskeyCredentialRequest,
           let identity = passkey.credentialIdentity as? ASPasskeyCredentialIdentity {
            switch passkey.extensionInput {
            case .none: break
            case .assertion(let input) where input.largeBlob == nil && input.prf == nil: break
            default:
                passkeyUnavailable("This website requests passkey extensions that Vault does not support yet.")
                return
            }
            presentPasskeys(PasskeyRequest(rpID: identity.relyingPartyIdentifier,
                clientDataHash: passkey.clientDataHash, allowedIDs: [identity.credentialID], userHandle: identity.userHandle,
                verification: .init(passkey.userVerificationPreference)))
            return
        }
        guard credentialRequest.type == .password || credentialRequest.type == .oneTimeCode else {
            extensionContext.cancelRequest(withError: ASExtensionError(.failed))
            return
        }
        presentVault(services: [credentialRequest.credentialIdentity.serviceIdentifier.identifier],
                     oneTimeCode: credentialRequest.type == .oneTimeCode,
                     requestedRecordID: credentialRequest.credentialIdentity.recordIdentifier)
    }

    override func performWithoutUserInteractionIfPossible(savePasswordRequest: ASSavePasswordRequest) {
        RecentPasswordSelection.purgeExpired()
        // Never save silently. Pending generated-password accounts require a
        // separate generation flow, which this extension does not advertise.
        extensionContext.cancelRequest(withError: ASExtensionError(
            savePasswordRequest.event == .generatedPasswordFilled ? .failed : .userInteractionRequired))
    }

    override func prepareInterface(for savePasswordRequest: ASSavePasswordRequest) {
        guard savePasswordRequest.event == .userInitiated || savePasswordRequest.event == .formDidDisappear else {
            extensionContext.cancelRequest(withError: ASExtensionError(.failed)); return
        }
        let request = PasswordSaveRequest(service: savePasswordRequest.serviceIdentifier.identifier,
            username: savePasswordRequest.credential.user, password: savePasswordRequest.credential.password)
        do { _ = try request.website }
        catch { extensionContext.cancelRequest(withError: ASExtensionError(.failed)); return }
        session?.lock()
        let vault = VaultSession(updatesAutoFillIndex: false, readScope: .autoFill(recordID: nil))
        session = vault; attemptedAutomaticUnlock = false
        show(AnyView(PasswordSaveView(vault: vault, request: request, save: { [weak self] choice, explicitSelection in
            Task { @MainActor in
                guard let self, self.session === vault,
                      await vault.savePassword(request, choice: choice, explicitSelection: explicitSelection),
                      self.mayComplete(vault) else { return }
                await self.extensionContext.completeSavePasswordRequest()
                self.discardPasswordSave(vault)
            }
        }, cancel: { [weak self] in
            guard let self, self.session === vault else { return }
            self.discardPasswordSave(vault)
            self.extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
        })))
        automaticallyUnlockIfNeeded()
    }

    private func discardPasswordSave(_ vault: VaultSession) {
        vault.lock()
        guard session === vault else { return }
        session = nil
        host?.willMove(toParent: nil); host?.view.removeFromSuperview(); host?.removeFromParent()
        host = nil
    }

    override func prepareInterfaceForExtensionConfiguration() {
        session?.lock()
        session = nil
        show(AnyView(AutoFillSetupView { self.extensionContext.completeExtensionConfigurationRequest() }))
    }

    private func presentVault(services: [String], oneTimeCode: Bool = false, requestedRecordID: String? = nil) {
        session?.lock()
        // Apple's OTP index intentionally has generic labels. Selecting one
        // suggestion therefore is not an account choice. Load all matching
        // accounts; only our recent same-origin login can skip account choice.
        let selectedRecordID = oneTimeCode ? nil : requestedRecordID
        let vault = VaultSession(updatesAutoFillIndex: false, readScope: .autoFill(recordID: selectedRecordID))
        session = vault
        attemptedAutomaticUnlock = false
        show(AnyView(AutoFillView(vault: vault, services: services, oneTimeCode: oneTimeCode, requestedRecordID: selectedRecordID, fill: { [weak self] item in
            guard let self, self.session === vault,
                  let item = vault.autoFillLogin(id: item.id, services: services) else { return }
            if oneTimeCode {
                guard let result = try? vault.verificationCode(itemID: item.id, at: Date()) else {
                    vault.error = "This verification code could not be generated."
                    return
                }
                guard self.mayComplete(vault) else { return }
                RecentPasswordSelection.clear()
                self.extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: result.code))
            } else {
                guard let username = item.username, let password = item.password else { return }
                guard self.mayComplete(vault) else { return }
                RecentPasswordSelection.remember(item.id, services: services)
                WebsiteLoginPreference.remember(item.id, services: services)
                self.extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: username, password: password))
            }
            vault.lock()
        }, cancel: { [weak self] in
            vault.lock()
            self?.extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
        })))
        // A new request can arrive while this controller is already visible.
        automaticallyUnlockIfNeeded()
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        RecentPasswordSelection.purgeExpired()
        interfaceVisible = true
        automaticallyUnlockIfNeeded()
    }

    private func automaticallyUnlockIfNeeded() {
        // A window exists before the presentation finishes. Starting Face ID
        // then can fail because iOS does not yet permit authentication UI.
        // Wait for didAppear, including when a request arrives during transition.
        guard interfaceVisible, !attemptedAutomaticUnlock, let vault = session, vault.cache != nil,
              vault.biometricEnabled, !vault.isUnlocked, !vault.busy else { return }
        attemptedAutomaticUnlock = true
        Task { await vault.unlock() }
    }

    private func show(_ content: AnyView) {
        loadViewIfNeeded()
        if let host { host.willMove(toParent: nil); host.view.removeFromSuperview(); host.removeFromParent() }
        // The fixed neutral appearance, once at the hosted root (DESIGN.md).
        let host = UIHostingController(rootView: AnyView(content.kitAppearance()))
        addChild(host)
        host.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor)
        ])
        host.didMove(toParent: self)
        self.host = host
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        interfaceVisible = false
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        session?.lock()
    }
}

struct AutoFillView: View {
    @Bindable var vault: VaultSession
    let services: [String]
    let oneTimeCode: Bool
    let requestedRecordID: String?
    let fill: (VaultItem) -> Void
    let cancel: () -> Void
    @State private var password = ""
    @State private var privacy = AutoFillPrivacy()
    @State private var attemptedAutomaticFill = false

    private var preferred: VaultItem? {
        RecentPasswordSelection.continuation(in: matches, services: services, oneTimeCode: oneTimeCode)
    }

    private var matches: [VaultItem] {
        vault.items.filter {
            $0.isLogin && $0.canViewSecrets && !$0.requiresMasterPassword &&
            (requestedRecordID == nil || $0.id.lowercased() == requestedRecordID?.lowercased()) &&
            (oneTimeCode ? !($0.totp ?? "").isEmpty : ($0.username != nil && $0.password != nil)) &&
            DomainMatcher.matches($0, services: services)
        }
    }

    private var lastUsedID: String? { WebsiteLoginPreference.preferredID(services: services) }
    private var groups: LoginMatchGroups {
        LoginMatchGroups(items: matches.filter { $0.id != preferred?.id }, services: services, preferredID: lastUsedID)
    }

    @ViewBuilder private func accountRows(_ items: [VaultItem]) -> some View {
        ForEach(items) { item in
            AutoFillRow(title: item.name, detail: item.username,
                        extra: item.uris.compactMap({ $0.uri.flatMap(WebsiteLoginPreference.host) }).first,
                        badge: item.id.lowercased() == lastUsedID ? "Last used" : nil) { fill(item) }
        }
    }

    private var requestedWebsite: String {
        let hosts = services.compactMap { service in
            RecentPasswordSelection.origin(service)
        }
        return Array(Set(hosts)).sorted().joined(separator: ", ")
    }

    private var noMatchDetail: String {
        var text = services.isEmpty ? "The website did not provide an address to match against your vault."
            : "No matching item for \(requestedWebsite.isEmpty ? "this website" : requestedWebsite). Check the saved website address and sync in Vault."
        if vault.skippedCount > 0 { text += " \(vault.skippedCount) vault items could not be loaded or are unsupported." }
        return text
    }

    var body: some View {
        AutoFillScreen(title: oneTimeCode ? "Verification codes" : "Vault", cancel: cancel, covered: privacy.covered) {
            if vault.cache == nil {
                AutoFillMessage("Open Vault first", detail: "Sign in and sync your vault before using AutoFill.", icon: .lock)
            } else if !vault.isUnlocked {
                AutoFillUnlock(biometricEnabled: vault.biometricEnabled, password: $password, busy: vault.busy, error: vault.error,
                               unlockWithBiometrics: { Task { await vault.unlock() } },
                               unlockWithPassword: {
                                   let value = password; password = ""
                                   Task { await vault.unlock(password: value) }
                               })
            } else if matches.isEmpty {
                AutoFillMessage(oneTimeCode ? "No verification code found" : "No login found", detail: noMatchDetail, icon: .key)
            } else {
                if !requestedWebsite.isEmpty {
                    Text(verbatim: requestedWebsite).font(.kitDetail).foregroundStyle(.secondary)
                        .padding(.horizontal, Kit.rowInset)
                }
                if let error = vault.error { AutoFillError(error) }
                if let preferred {
                    KitGroup("Account used for sign-in") {
                        AutoFillRow(title: oneTimeCode ? "Fill verification code" : "Fill password",
                                    detail: preferred.name, extra: preferred.username) { fill(preferred) }
                    }
                }
                if oneTimeCode {
                    Text(preferred == nil ? "Choose the account you’re signing in to." : "Or choose another account.")
                        .font(.kitDetail).foregroundStyle(.secondary).padding(.horizontal, Kit.rowInset)
                }
                if !groups.exact.isEmpty {
                    KitGroup("This website") { accountRows(groups.exact) }
                }
                if !groups.related.isEmpty {
                    KitGroup("Related websites") { accountRows(groups.related) }
                }
            }
        }
        .onChange(of: vault.isUnlocked, initial: true) { _, unlocked in
            if unlocked { privacy.didUnlock() }
        }
        .onChange(of: vault.isUnlocked && !vault.isUnlocking, initial: true) { _, ready in
            // Trust only Vault's recent explicit password selection, never
            // Safari's generic indexed record or the first domain match.
            if ready, !attemptedAutomaticFill, let item = preferred {
                attemptedAutomaticFill = true
                fill(item)
            }
        }
        // Credential-provider UI is hosted in another app. SwiftUI scenePhase
        // is not a reliable source of host activity for an app extension.
        .onReceive(NotificationCenter.default.publisher(for: .NSExtensionHostWillResignActive)) { _ in
            privacy.willResignActive()
        }
        .onReceive(NotificationCenter.default.publisher(for: .NSExtensionHostDidBecomeActive)) { _ in
            privacy.didBecomeActive()
        }
        .onReceive(NotificationCenter.default.publisher(for: .NSExtensionHostDidEnterBackground)) { _ in
            privacy.didEnterBackground()
            password = ""
            vault.lock()
        }
        .privacySensitive()
    }
}
