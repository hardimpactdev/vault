import AppKit
import LocalAuthentication
import VaultCore

extension ChromeFillController {
    /// Touch ID is the default here too. An unlock that was in flight when this
    /// request arrived has ended without unlocking by the time this runs, and that
    /// is no reason for the master password: only an impossible sensor or the
    /// user's own choice is.
    func combinedUnlock(_ vault: VaultSession) async -> Bool {
        if hasNativePasskeyPanel { return await unlockInPasskeyPanel(vault) }

        let owner = VaultUnlockRequest()
        owner.validate = { [weak self] in self?.finished == false && self?.authorized == true }
        unlockRequest = owner
        let approval = SSHApproval(request: owner,
            biometric: vault.biometricEnabled && canAuthenticate(owner.context), lifetime: authenticationLifetime,
            authorize: { [weak self] password, request in
                guard let self, !finished, request.isValid, !vault.busy else { return false }
                // A different request may have unlocked while this panel attached.
                if vault.isUnlocked { return true }
                let unlocked: Bool
                if let authenticateRequest { unlocked = await authenticateRequest(vault, password, request) }
                else { unlocked = await vault.unlock(password: password, reason: "unlock Vault for \(source.name)", request: request) }
                if unlocked && vault.isUnlocked {
                    noteActivity()
                    recordAccess(.unlock, .allowed)
                    // This ceremony's own Touch ID or password is its user verification.
                    if browserRequest != nil { verifiedAt = .now }
                }
                return unlocked
            }, revoke: { [weak vault] request in vault?.cancelUnlock(request) })
        activeApproval = approval
        #if DEBUG
        approval.debugSurface = "browser-unlock"
        #endif
        vault.observeLock(for: owner)
        defer {
            if authenticationPanel.approval === approval { authenticationPanel.close() }
            activeApproval = nil
        }
        var displaySource = source
        displaySource.destination = request?.host ?? displaySource.destination
        guard authenticationPanel.show(.init(requester: displaySource, title: Self.unlockTitle(source)),
            approval: approval, useAnotherProvider: request?.mode.hasPrefix("passkey-") == true && ceremonyPolicy.requiresDocumentConfirmation ? { [weak self] in self?.useBrowser() } : nil) else {
            approval.cancel(); return false
        }
        desktop?.sessionChanged()
        let allowed = await approval.run()
        guard allowed, owner.isValid, !finished, !Task.isCancelled, vault.isUnlocked else { return false }
        return true
    }

    /// Retire only this panel's attempt on hide/deadline. Password choice survives renewal.
    private func unlockInPasskeyPanel(_ vault: VaultSession) async -> Bool {
        while !finished && !Task.isCancelled {
            // A hidden panel waits for its tab; Try again waits for a click.
            while (!passkeyPanel.visible || passkeyCancelled) && !finished {
                do { try await Task.sleep(for: .milliseconds(50)) }
                catch { return false }
            }
            guard !finished, !Task.isCancelled else { return false }
            if vault.isUnlocked { return true }
            let owner = VaultUnlockRequest()
            owner.validate = { [weak self] in
                self?.finished == false && self?.authorized == true && self?.passkeyPanel.visible == true
            }
            unlockRequest = owner
            let chosen = passkeyPasswordChosen
            weak var current: SSHApproval?
            let approval = SSHApproval(request: owner,
                biometric: !chosen && vault.biometricEnabled && canAuthenticate(owner.context),
                lifetime: authenticationLifetime,
                authorize: { [weak self] password, request in
                    guard let self, !finished, request.isValid else { return false }
                    // A busy vault is no reason for the password: Touch ID asks again.
                    if vault.busy { if password == nil { _ = restartTouchID(current) }; return false }
                    // Another flow unlocked: no prompt, and that unlock is not this ceremony's.
                    if vault.isUnlocked { return true }
                    let unlocked: Bool
                    if let authenticateRequest { unlocked = await authenticateRequest(vault, password, request) }
                    else { unlocked = await vault.unlock(password: password, reason: "unlock Vault for \(source.name)", request: request) }
                    if unlocked && vault.isUnlocked && request.isValid {
                        unlockedByCeremony = true
                        noteActivity()
                        recordAccess(.unlock, .allowed)
                        if browserRequest != nil { verifiedAt = .now }
                    }
                    // Cancelled or failed Touch ID asks again with Touch ID.
                    if !unlocked, password == nil, !finished { _ = restartTouchID(current) }
                    return unlocked
                }, revoke: { [weak vault] in vault?.cancelUnlock($0) })
            current = approval
            activeApproval = approval
            #if DEBUG
            approval.debugSurface = "passkey-panel"
            #endif
            vault.observeLock(for: owner)
            let started = ContinuousClock.now
            let allowed = await approval.run()
            activeApproval = nil
            if owner.continuesWithoutBrowser { return false }
            vault.stopObservingLock(for: owner)
            if allowed, owner.isValid, !finished, vault.isUnlocked {
                return true
            }
            // Cancellation from Close/abort ends the loop. Expiry renews, a hidden
            // panel waits for its tab, and a password choice restarts on the password.
            owner.invalidate()
            if unlockRequest === owner { unlockRequest = nil }
            if !approval.timedOut, passkeyPanel.visible, passkeyPasswordChosen == chosen { touchIDEnded(after: started) }
        }
        return false
    }

    /// Touch ID ended without a result. Unless Touch ID is now impossible, end
    /// this prompt so the ceremony asks with Touch ID again. Returns false when
    /// the master password takes over in place.
    private func restartTouchID(_ approval: SSHApproval?) -> Bool {
        guard canAuthenticate(LAContext()) else { return false }
        approval?.cancel()
        return true
    }

    /// A prompt ended on screen without a result, and Touch ID asks again.
    /// Three quick endings in a row stop at Try again instead of looping.
    private func touchIDEnded(after started: ContinuousClock.Instant) {
        quickTouchIDEndings = started.duration(to: .now) < Self.quickTouchIDEnding ? quickTouchIDEndings + 1 : 0
        if quickTouchIDEndings >= 3 {
            passkeyStopReason = "Touch ID did not respond"; passkeyCancelled = true
            #if DEBUG
            DebugAuthLog.note("passkey-panel stopped reason=\"\(passkeyStopReason)\"")
            #endif
        }
    }

    #if DEBUG
    func showPasskeyDemoApproval(biometric: Bool = true) {
        #if VAULT_STUDIO
        activeApproval = studioPasskeyApproval(biometric: biometric)
        #else
        activeApproval = SSHApproval(biometric: biometric, authorize: { _, _ in false }, revoke: { _ in })
        #endif
    }

    /// Public fixtures only: a Conn passkey request with no relay and no socket.
    func demoConn(_ value: VaultPasskeyRequest) {
        passkeyRequest = value; request = value.ceremony; requestID = value.id
        if case .success(let web) = value.web() { browserRequest = web }
        passkeyPanel.standalone = true
        passkeyPanel.anchor = value.anchor
    }
    #endif

    func passkeyVisibilityChanged(_ visible: Bool) {
        guard visible else { activeApproval?.cancel(); return }
        // A new presentation starts on Touch ID, also after Try again or a password choice.
        passkeyPasswordChosen = false
        quickTouchIDEndings = 0
        // A stopped unlock asks again when the panel shows again.
        if passkeyCancelled, !usingPasskey, message == nil { passkeyCancelled = false }
    }

    /// "Use master password". On the locked panel the unlock restarts on the password;
    /// in the check for an unlocked Vault (sign-in or creation), that check restarts
    /// on the password in the same panel or window.
    func passkeyPassword() {
        #if VAULT_STUDIO
        passkeyCancelled = false
        activeApproval = studioPasskeyApproval(biometric: false)
        return
        #endif
        if vault?.isUnlocked == true {
            guard usingPasskey || pairing != nil, let approval = activeApproval,
                  approval.mode == .biometric, approval.result == nil else { return }
            passkeyPasswordChosen = true
            passiveAttempt = false
            approval.cancel()
            return
        }
        guard hasNativePasskeyPanel else { return }
        passkeyPasswordChosen = true
        passkeyCancelled = false
        activeApproval?.cancel()
    }

    func clearPasskeyPassword() {
        activeApproval?.password = ""
        passkeyPasswordRevision += 1
    }

    func passkeyEscape() {
        guard !submittingPasskey else { return }
        if let approval = activeApproval, approval.mode == .password, !approval.password.isEmpty {
            clearPasskeyPassword(); return
        }
        if activeApproval?.mode == .biometric, ceremonyPolicy.requiresDocumentConfirmation, !usingPasskey {
            passkeyPassword(); return
        }
        finish()
    }

    private func confirmPasskeyDocument() async -> Bool {
        // Conn has no tab document to confirm; its panel's own presence and the
        // Touch ID check stand in for it.
        guard hasNativePasskeyPanel, ceremonyPolicy.requiresDocumentConfirmation else { return true }
        guard await passkeyPanel.awaitCurrent(), !finished, confirmationReply == nil else { return false }
        let nonce = UUID().uuidString
        confirmationID = nonce
        let confirmed = await withCheckedContinuation { continuation in
            confirmationReply = continuation
            if !write(ChromeFillResponse(id: requestID ?? "", status: "confirm", confirmation: nonce)) {
                finish(outcome: .failed)
            }
        }
        guard confirmed, !finished else { return false }
        return await passkeyPanel.awaitCurrent()
    }

    /// A sole match is not a user action. Even optional UV needs fresh proof
    /// when no one clicked a row, including after a long wait for a hidden tab.
    func signWhenShown(_ key: VaultPasskey) {
        if passkeyPanel.visible {
            usePasskey(key, automatic: true)
            return
        }
        Task { [weak self] in
            while let self, !self.finished, self.vault?.isUnlocked == true, !self.passkeyPanel.visible {
                try? await Task.sleep(for: .milliseconds(50))
            }
            guard let self, !self.finished, self.vault?.isUnlocked == true, self.selectedPasskey == nil else { return }
            self.usePasskey(key, automatic: true)
        }
    }

    /// An explicit native choice.
    func choosePasskey(_ key: VaultPasskey) {
        guard !usingPasskey, !finished else { return }
        selectedPasskey = key; passkeyCancelled = false; message = nil
        usePasskey(key)
    }

    /// Try again after a failed sign-in signs the same identity again. On a locked
    /// panel it resumes the unlock, which always asks with Touch ID.
    func retryPasskey() {
        message = nil; passkeyCancelled = false
        passkeyPasswordChosen = false
        quickTouchIDEndings = 0
        if passkeyLookup == .failed, !finished {
            passkeyLookup = .pending
            Task { await unlock() }
            return
        }
        guard vault?.isUnlocked == true, let selectedPasskey else { return }
        choosePasskey(selectedPasskey)
    }

    func usePasskey(_ selected: VaultPasskey? = nil, choice: PasskeySaveChoice? = nil, automatic: Bool = false) {
        #if VAULT_STUDIO
        studioAction("Used demo passkey"); return
        #endif
        guard connection.app == nil || (capability == .trustedBrowserPasskeys && ceremonyPolicy.standalone),
              authorized, operationTask == nil, let web = browserRequest, let vault, let request, vault.isUnlocked else { return }
        // A sign-in needs this ceremony's native panel and one of the identities it
        // shows. The panel's document round trip below proves the tab is current.
        if !web.creating {
            guard hasNativePasskeyPanel, let selected, browserPasskeys.contains(where: { $0.id == selected.id }) else {
                passkeyFailed("Choose a passkey in Vault's panel to continue."); return
            }
            guard reviewed(selected.info.cipherId) else { finish(outcome: .cancelled); return }
            selectedPasskey = selected
        }
        usingPasskey = true; message = nil; vault.error = nil
        passiveAttempt = automatic && isConditional
        operationTask = Task {
            do {
                let sessionAuthorized = try vault.passkeySessionAuthorization()
                let needsVerification = automatic || ceremonyPolicy.requiresVerification(for: web)
                if needsVerification, !userVerified {
                    guard await verifyUserForCeremony(), !finished, !Task.isCancelled else {
                        if !finished { passkeyFailed("Vault could not confirm it is you. Try again, or cancel.") }
                        return
                    }
                }
                passiveAttempt = false
                // The user may have changed tabs while the sensor was waiting.
                guard await (confirmDocument ?? { await self.confirmPasskeyDocument() })(), !finished, !Task.isCancelled else {
                    if !finished { passkeyFailed("The Chrome tab is not active. Return to it and choose a passkey.") }
                    return
                }
                guard await sessionAuthorized() else { finish(outcome: .cancelled); return }
                let freshlyVerified = userVerified
                guard !needsVerification || freshlyVerified else { finish(outcome: .failed); return }
                let verified: @Sendable () async -> Bool = { [weak self] in
                    guard await sessionAuthorized() else { return false }
                    return await MainActor.run {
                        guard let self, !self.finished else { return false }
                        if !self.authorized { return false }
                        if !web.creating, let key = self.selectedPasskey, !self.reviewed(key.info.cipherId) { return false }
                        if freshlyVerified && !self.userVerified { return false }
                        return !self.hasNativePasskeyPanel || self.passkeyPanel.current
                    }
                }
                guard !finished, !Task.isCancelled else { return }
                let response: String?
                if web.creating {
                    if let createPasskey { response = try await createPasskey(web, choice, verified) }
                    else {
                        let prepared = await vault.registerPreparedPasskey(web.registration, choice: choice, willSubmit: {
                            guard !self.finished, self.authorized, !Task.isCancelled,
                                  !freshlyVerified || self.userVerified else { throw CancellationError() }
                            self.submittingPasskey = true
                        }) { client, existing, target, authorized in
                            try await web.prepare(client: client, existing: existing, target: target, freshlyVerified: freshlyVerified, authorized: {
                                guard await verified() else { return false }
                                return await authorized()
                            })
                        }
                        if submittingPasskey && prepared == nil {
                            finish(message: vault.error ?? "Passkey registration could not be confirmed.", outcome: .failed)
                            return
                        }
                        response = prepared?.webResponse
                    }
                } else if let selected, let offerRevision, reviewed(selected.info.cipherId) {
                    if let assertPasskey { response = try await assertPasskey(web, selected, verified) }
                    else { response = try await vault.assertBrowserPasskey(web, selected: selected, revision: offerRevision, freshlyVerified: freshlyVerified, verified: verified) }
                } else { passkeyFailed("Choose a passkey to continue."); return }
                guard !finished, !Task.isCancelled else { return }
                guard await verified() else {
                    finish(outcome: vault.isUnlocked && authorized ? .failed : .cancelled)
                    return
                }
                if let response {
                    finish(response: ChromeFillResponse(id: request.id, status: "ok", passkey: response))
                } else if ceremonyPolicy.standalone, web.creating, vault.error == PasskeyRegistration.excludedMessage {
                    finish(response: ChromeFillResponse(id: request.id, status: "error", message: vault.error, error: "InvalidStateError"),
                           outcome: .failed)
                } else { passkeyFailed(vault.error ?? "Passkey operation did not finish.") }
            } catch {
                if !finished {
                    passkeyFailed(ceremonyPolicy.standalone ? "Passkey operation did not finish. Try again, or cancel."
                                                : "Passkey operation did not finish. Use another provider or try again.")
                }
            }
        }
    }
    /// Touch ID or the master password, asked in this ceremony's own panel for the passkey
    /// about to sign or be created. Cancelling it does not lock Vault.
    /// "Use master password", or a Touch ID that ends without a result (cancelled, failed
    /// or its control detached), falls back to the password field in the same panel.
    /// A passive attempt does not fall back: only "Use master password" leads to the password.
    /// Close, Cancel, Escape, a hidden panel and expiry end it.
    func verifyUserForCeremony() async -> Bool {
        var touchIDEnded = false
        defer { passkeyPasswordChosen = false }
        while let vault, vault.isUnlocked, !finished, !Task.isCancelled {
            let owner = VaultUnlockRequest()
            owner.validate = { [weak self] in self?.finished == false && self?.authorized == true }
            let reason = pairing != nil ? "pair a connected app with Vault" : "\(request?.mode == "passkey-create" ? "create a passkey" : "sign in") on \(request?.host ?? "this website") with Vault"
            let biometric = !touchIDEnded && !passkeyPasswordChosen && vault.biometricEnabled && canAuthenticate(owner.context)
            guard biometric || !passiveAttempt else { break }
            weak var current: SSHApproval?
            let approval = SSHApproval(request: owner, biometric: biometric,
                lifetime: authenticationLifetime,
                authorize: { [weak self] password, request in
                    guard let self, !finished, request.isValid else { return false }
                    let verified: Bool
                    if !vault.isUnlocked { verified = false }
                    else if let verifyUserRequest { verified = await verifyUserRequest(vault, password, request) }
                    else if let password { verified = await vault.verifyMasterPassword(password, request: request) }
                    else {
                        request.setEvaluating(true)
                        defer { request.setEvaluating(false) }
                        verified = (try? await request.context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)) ?? false
                    }
                    // A failed approval turns into the password field by itself. End it instead, so
                    // the loop below decides between the identities and a password with the keyboard.
                    if !verified, password == nil, isConditional { current?.cancel() }
                    return verified
                }, revoke: { _ in })
            current = approval
            if !biometric, isConditional { passkeyPanel.takeFocus() }
            activeApproval = approval
            #if DEBUG
            approval.debugSurface = "conn-passkey-verify"
            #endif
            let allowed = await approval.run()
            if allowed, owner.isValid, !finished, vault.isUnlocked {
                if activeApproval === approval { activeApproval = nil }
                verifiedAt = .now
                return true
            }
            let showing = registry.pairingController === self || (hasNativePasskeyPanel ? passkeyPanel.visible : window?.isVisible == true)
            guard approval.mode == .biometric, !approval.timedOut, showing, !finished, !Task.isCancelled, vault.isUnlocked else {
                if activeApproval === approval { activeApproval = nil }
                return false
            }
            guard !passiveAttempt else { break }
            touchIDEnded = true
        }
        activeApproval = nil
        return false
    }

    func passkeyFailed(_ text: String) {
        guard !finished else { return }
        usingPasskey = false
        // Nobody asked for this attempt, so its end is no error: the identities wait for a click.
        if passiveAttempt { passiveAttempt = false; selectedPasskey = nil; message = nil }
        else { message = text }
        operationTask = nil; showWindow()
    }
    /// A trusted browser app has no other provider to go back to: leaving ends the request as a cancel.
    func useBrowser() {
        guard !submittingPasskey else { return }
        if ceremonyPolicy.standalone { finish(); return }
        finish(response: ChromeFillResponse(id: requestID ?? "", status: "fallback"))
    }
}
