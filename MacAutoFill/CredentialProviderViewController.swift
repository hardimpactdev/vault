import AppKit
import AuthenticationServices
import os
import SwiftUI
import DesignKit
import VaultCore

@MainActor final class MacCredentialProviderViewController: ASCredentialProviderViewController {
    override init(nibName nibNameOrNil: NSNib.Name?, bundle nibBundleOrNil: Bundle?) {
        super.init(nibName: nibNameOrNil, bundle: nibBundleOrNil)
        RecentPasswordSelection.purgeExpired()
    }

    required init?(coder: NSCoder) {
        super.init(coder: coder)
        RecentPasswordSelection.purgeExpired()
    }

    private var host: NSViewController?
    private var session: VaultSession?
    private var services: [String] = []
    private var assertion: PasskeyRequest?
    private var registration: PasskeyRegistrationRequest?
    private var code = false
    private var started = false
    private var configuring = false
    private var requestedID: String?
    private var proxy: NativePasskeyProxy?
    private var requestID = UUID()

    private func resetRequest() {
        RecentPasswordSelection.purgeExpired()
        requestID = UUID()
        session?.lock(); services = []; assertion = nil; registration = nil
        code = false; configuring = false; requestedID = nil; proxy = nil
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        resetRequest(); services = serviceIdentifiers.map(\.identifier); present()
    }
    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        resetRequest(); services = serviceIdentifiers.map(\.identifier); code = true; present()
    }
    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier], requestParameters: ASPasskeyCredentialRequestParameters) {
        resetRequest()
        guard requestParameters.extensionInput?.prf == nil, requestParameters.extensionInput?.largeBlob == nil else { cancel(); return }
        services = serviceIdentifiers.map(\.identifier)
        assertion = PasskeyRequest(rpID: requestParameters.relyingPartyIdentifier,
            clientDataHash: requestParameters.clientDataHash, allowedIDs: requestParameters.allowedCredentials,
            verification: .init(requestParameters.userVerificationPreference))
        present()
    }
    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        resetRequest()
        // Even a sole system-selected identity needs an explicit native action.
        extensionContext.cancelRequest(withError: NativePasskeyPolicy.withoutInteraction)
    }
    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        resetRequest()
        if let passkey = credentialRequest as? ASPasskeyCredentialRequest,
           let identity = passkey.credentialIdentity as? ASPasskeyCredentialIdentity {
            switch passkey.extensionInput {
            case .none: break
            case .assertion(let input) where input.prf == nil && input.largeBlob == nil: break
            default: cancel(); return
            }
            assertion = PasskeyRequest(rpID: identity.relyingPartyIdentifier, clientDataHash: passkey.clientDataHash,
                allowedIDs: [identity.credentialID], userHandle: identity.userHandle,
                verification: .init(passkey.userVerificationPreference))
            services = [identity.relyingPartyIdentifier]
        } else if let password = credentialRequest.credentialIdentity as? ASPasswordCredentialIdentity {
            services = [password.serviceIdentifier.identifier]; requestedID = password.recordIdentifier
        } else if let otp = credentialRequest.credentialIdentity as? ASOneTimeCodeCredentialIdentity {
            services = [otp.serviceIdentifier.identifier]; code = true
        } else { cancel(); return }
        present()
    }
    override func prepareInterfaceForExtensionConfiguration() { resetRequest(); configuring = true; present() }
    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        resetRequest()
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else { cancel(); return }
        switch request.extensionInput {
        case .none: break
        case .registration(let value) where value.prf == nil && value.largeBlob == nil: break
        default: cancel(); return
        }
        registration = PasskeyRegistrationRequest(rpID: identity.relyingPartyIdentifier, userName: identity.userName,
            userHandle: identity.userHandle, clientDataHash: request.clientDataHash,
            algorithms: request.supportedAlgorithms.map { Int64($0.rawValue) }, excludedIDs: request.excludedCredentials?.map(\.credentialID) ?? [],
            verification: .init(request.userVerificationPreference))
        present()
    }
    private func present() {
        session?.lock(); host?.removeFromParent(); host?.view.removeFromSuperview()
        let vault = VaultSession(updatesAutoFillIndex: false, readScope: .autoFill(recordID: requestedID)); session = vault; started = false
        if let registration, NativePasskeyPolicy.canUseDesktop(registration.verification) {
            proxy = NativePasskeyProxy(ceremony: .init(creating: true, rpID: registration.rpID,
                clientDataHash: registration.clientDataHash, userHandle: registration.userHandle,
                userName: registration.userName, algorithms: registration.algorithms, excludedIDs: registration.excludedIDs, verification: registration.verification))
        } else if let assertion, NativePasskeyPolicy.canUseDesktop(assertion.verification) {
            proxy = NativePasskeyProxy(ceremony: .init(creating: false, rpID: assertion.rpID,
                clientDataHash: assertion.clientDataHash, allowedIDs: assertion.allowedIDs, userHandle: assertion.userHandle, verification: assertion.verification))
        }
        let controller = ContentSizedHostingController(content: MacProviderView(vault: vault, services: services,
            assertion: assertion, registration: registration, code: code, configuring: configuring, requestedID: requestedID, proxy: proxy,
            done: { [weak self] in self?.session?.lock(); self?.extensionContext.completeExtensionConfigurationRequest() },
            fill: { [weak self] item in
                guard let self, self.session === vault else { return }
                self.fill(item)
            }, usePasskey: { [weak self] id in
                guard let self, self.session === vault else { return }
                self.usePasskey(id)
            }, create: { [weak self] choice in
                guard let self, self.session === vault else { return }
                self.create(choice)
            }, cancel: { [weak self] in self?.cancel() }))
        addChild(controller); view.addSubview(controller.view); controller.view.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([controller.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            controller.view.trailingAnchor.constraint(equalTo: view.trailingAnchor), controller.view.topAnchor.constraint(equalTo: view.topAnchor),
            controller.view.bottomAnchor.constraint(equalTo: view.bottomAnchor)])
        host = controller
        preferredContentSize = controller.preferredContentSize
    }
    override func preferredContentSizeDidChange(for viewController: NSViewController) {
        super.preferredContentSizeDidChange(for: viewController)
        if viewController === host { preferredContentSize = viewController.preferredContentSize }
    }
    override func viewDidAppear() {
        super.viewDidAppear()
        RecentPasswordSelection.purgeExpired()
        guard !started, let session else { return }; started = true
        let activeProxy = proxy
        Task {
            if let activeProxy { await activeProxy.begin() }
            guard self.session === session, self.proxy === activeProxy else { return }
            if activeProxy?.ready != true, session.biometricEnabled {
                // The system sheet already shows the site; the prompt names the app behind it.
                let app = NSWorkspace.shared.frontmostApplication?.localizedName
                await session.unlock(reason: app.map { "unlock Vault for \($0)" } ?? "Unlock Vault")
                Logger(subsystem: "com.nckrtl.vault", category: "access")
                    .notice("autofill: \(session.isUnlocked ? "allowed" : "cancelled", privacy: .public)")
            }
        }
    }
    override func viewDidDisappear() { super.viewDidDisappear(); resetRequest() }
    private func cancel() {
        if assertion != nil || registration != nil {
            let id = requestID
            let operation: NativePasskeyMessage.Operation = registration == nil ? .assertion : .registration
            Task { await NativePasskeyProxy.report(id: id, operation: operation, result: .cancelled) }
        }
        resetRequest()
        extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
    }

    private func mayComplete(_ vault: VaultSession, proxyResult: NativePasskeyProviderResponse? = nil) -> Bool {
        guard session === vault else { return false }
        let allowed = proxyResult.map { vault.acceptsProviderReceipt($0.receipt) } ?? vault.canReleaseCredentials()
        guard allowed else {
            resetRequest()
            extensionContext.cancelRequest(withError: ASExtensionError(.failed))
            return false
        }
        return true
    }
    private func fill(_ item: VaultItem) {
        guard let vault = session, requestedID == nil || item.id.lowercased() == requestedID?.lowercased(),
              let item = vault.autoFillLogin(id: item.id, services: services) else { return }
        if code {
            guard let value = try? vault.verificationCode(itemID: item.id, at: .now) else { return }
            guard mayComplete(vault) else { return }
            RecentPasswordSelection.clear()
            extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: value.code)) { _ in Task { @MainActor in vault.lock() } }
        } else if let username = item.username, let password = item.password {
            guard mayComplete(vault) else { return }
            RecentPasswordSelection.remember(item.id, services: services)
            WebsiteLoginPreference.remember(item.id, services: services)
            extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: username, password: password)) { _ in Task { @MainActor in vault.lock() } }
        }
    }
    private func usePasskey(_ id: String) {
        guard let vault = session, let request = assertion else { return }
        Task {
            guard self.session === vault else { return }
            let attempt = requestID
            if let proxy, proxy.ready {
                guard let result = await proxy.complete(id: attempt, selectedID: id) else {
                    // A local retry is a distinct attempt from the failed desktop request.
                    if requestID == attempt { requestID = UUID() }
                    return
                }
                guard self.proxy === proxy, mayComplete(vault, proxyResult: result) else { return }
                await completeNativeAssertion(result, rpID: request.rpID, hash: request.clientDataHash)
                return
            }
            guard self.session === vault, vault.isUnlocked else { return }
            var request = request
            request.freshlyVerified = true // This provider created and unlocked a new session for this request.
            guard let result = await vault.assertPasskey(id: id, request: request), mayComplete(vault) else {
                await NativePasskeyProxy.report(id: attempt, operation: .assertion, result: .failed)
                if requestID == attempt { requestID = UUID() }
                return
            }
            let expired = await extensionContext.completeAssertionRequest(using: ASPasskeyAssertionCredential(userHandle: result.userHandle,
                relyingParty: request.rpID, signature: result.signature, clientDataHash: request.clientDataHash,
                authenticatorData: result.authenticatorData, credentialID: result.credentialId))
            vault.lock()
            await NativePasskeyProxy.report(id: attempt, operation: .assertion, result: expired ? .failed : .allowed)
        }
    }
    private func completeNativeAssertion(_ result: NativePasskeyProviderResponse, rpID: String, hash: Data) async {
        guard let handle = result.userHandle, let signature = result.signature,
              let data = result.authenticatorData, let credentialID = result.credentialID else { return }
        await extensionContext.completeAssertionRequest(using: ASPasskeyAssertionCredential(userHandle: handle,
            relyingParty: rpID, signature: signature, clientDataHash: hash,
            authenticatorData: data, credentialID: credentialID))
    }
    private func create(_ choice: PasskeySaveChoice?) {
        guard let vault = session, let request = registration else { return }
        Task {
            guard self.session === vault else { return }
            let attempt = requestID
            if let proxy, proxy.ready {
                guard let result = await proxy.complete(id: attempt, choice: choice) else {
                    if requestID == attempt { requestID = UUID() }
                    return
                }
                guard self.proxy === proxy, let credentialID = result.credentialID, let attestation = result.attestationObject,
                      mayComplete(vault, proxyResult: result) else { return }
                await extensionContext.completeRegistrationRequest(using: ASPasskeyRegistrationCredential(relyingParty: request.rpID,
                    clientDataHash: request.clientDataHash, credentialID: credentialID, attestationObject: attestation))
                return
            }
            guard self.session === vault, vault.isUnlocked else { return }
            var request = request
            request.freshlyVerified = true
            guard let result = await vault.registerPasskey(request, choice: choice), mayComplete(vault) else {
                await NativePasskeyProxy.report(id: attempt, operation: .registration, result: .failed)
                if requestID == attempt { requestID = UUID() }
                return
            }
            let expired = await extensionContext.completeRegistrationRequest(using: ASPasskeyRegistrationCredential(relyingParty: request.rpID,
                clientDataHash: request.clientDataHash, credentialID: result.credentialId, attestationObject: result.attestationObject))
            vault.lock()
            await NativePasskeyProxy.report(id: attempt, operation: .registration, result: expired ? .failed : .allowed)
        }
    }
}
