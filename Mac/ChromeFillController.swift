import AppKit
import LocalAuthentication
import Observation
import SwiftUI
import VaultCore

@MainActor @Observable
final class ChromeFillController: NSObject, NSWindowDelegate {
    var request: ChromeFillRequest?
    /// A connected app database request. It never has a website, so `request` stays nil.
    var databaseRequest: VaultDatabaseRequest?
    var loginRequest: VaultLoginRequest?
    var pairing: PairingWindow?
    var promptPermit: ConnectedAppLimits.Permit?
    var pickRequest: ConnectedPickRequest?
    var selection: ConnectedSelection?
    let connection: AuthenticatedConnection
    let registry: ConnectedAppRegistry
    let recordAccess: AccessHistory.Recorder
    var source: AccessRequester { connection.client.requester }
    var capability: ConnectedAppCapability?
    var releaseOperation: AccessOperation?
    var confirmation: ConnectedAppConfirmation?
    var passkeyRequest: VaultPasskeyRequest?
    /// Conn asks for a page's conditional `get()`. No one acted yet, so it never unlocks,
    /// and it shows a window only for a match.
    var isConditional: Bool { passkeyRequest?.isConditional == true }
    /// Touch ID of a conditional request that started by itself. Until the user acts,
    /// its end returns to the identities and never asks for the master password.
    var passiveAttempt = false
    var ceremonyPolicy: PasskeyCeremonyPolicy {
        if let app = connection.app, passkeyRequest != nil { return .trustedBrowserApp(app) }
        return .chromeExtension
    }
    var authorized: Bool {
        guard connection.app != nil else { return true }
        guard !finished else { return false }
        if let promptPermit, !registry.limits.current(promptPermit) { return false }
        // A disconnect or second request can precede its main-actor callback.
        switch transport {
        case .socket(let input, _):
            var descriptor = pollfd(fd: input.fileDescriptor, events: Int16(POLLIN), revents: 0)
            guard poll(&descriptor, 1, 0) == 0 else { return false }
        case .xpc(let call):
            guard call.authorized else { return false }
        }
        if let pairing, let vault { return registry.accepts(pairing, in: vault) }
        guard let capability else { return false }
        return registry.authorizes(connection, capability)
    }

    var requestID: String?
    var vault: VaultSession?
    var message: String?
    var browserPasskeys: [VaultPasskey] = []
    private(set) var offerRevision: UUID?

    private var reviewedItems: [String: UUID] = [:]
    var submittingPasskey = false

    func reviewed(_ id: String) -> Bool {
        guard let vault, offerRevision == vault.authorizationGeneration else { return false }
        return vault.stillReviewed(id, in: reviewedItems)
    }

    func observeOffer(in vault: VaultSession, revision: UUID) {
        offerRevision = revision
        reviewedItems = vault.itemRevisions
        watchAuthorization(revision)
    }

    private func watchAuthorization(_ revision: UUID) {
        guard let vault, !finished else { return }
        withObservationTracking {
            _ = vault.authorizationGeneration
            _ = vault.itemRevisions
        } onChange: { [weak self] in
            Task { @MainActor in
                guard let self, !self.finished, self.offerRevision == revision, let vault = self.vault else { return }
                let selected = self.confirmation?.reviewed.itemID ?? self.selection?.reviewed.itemID ?? self.selectedPasskey?.info.cipherId
                if vault.authorizationGeneration == revision, selected.map(self.reviewed) != false {
                    self.watchAuthorization(revision)
                } else if self.awaitingSelection, !vault.isUnlocked {
                    self.finish(response: .init(id: self.requestID ?? "", status: "locked"), outcome: .cancelled)
                } else { self.finish(outcome: .cancelled) }
            }
        }
    }
    var browserRequest: BrowserPasskeyRequest? {
        didSet {
            // Both bridges classify validated requests before prompting. Keep the
            // operation through teardown so finish can record the delivery result.
            if let browserRequest {
                releaseOperation = browserRequest.creating ? .passkeyCreate : .passkeySignIn
            }
        }
    }
    enum PasskeyLookup { case pending, loading, loaded, failed, finished }
    var passkeyLookup: PasskeyLookup = .pending
    var loadingPasskeys: Bool {
        browserRequest?.creating == false && (passkeyLookup == .pending || passkeyLookup == .loading)
    }

    func completePasskeyLookup(_ keys: [VaultPasskey], in vault: VaultSession, revision: UUID) {
        guard !finished, vault.isUnlocked, revision == vault.authorizationGeneration else {
            finish(outcome: .cancelled)
            return
        }
        observeOffer(in: vault, revision: revision)
        browserPasskeys = keys
        passkeyLookup = .loaded
    }

    var usingPasskey = false
    /// The identity this ceremony signs with, marked with a check while it signs.
    var selectedPasskey: VaultPasskey?
    /// The unlock's Touch ID stopped without a result: dismissed, or it kept ending
    /// by itself. The panel stays open with Try again, which asks with Touch ID.
    var passkeyCancelled = false
    /// Why Touch ID stopped, shown next to Try again.
    var passkeyStopReason = "Touch ID was cancelled"
    /// This ceremony's own unlock succeeded. That Touch ID or password is a user
    /// action, so a passive offer may then sign its one match without a click.
    var unlockedByCeremony = false
    var operationTask: Task<Void, Never>?
    var window: NSWindow?
    var finished = false
    enum Transport {
        case socket(FileHandle, FileHandle)
        case xpc(ConnectedAppsXPC.Call)
    }
    let transport: Transport
    private let onFinish: () -> Void
    private let presentWindow: @MainActor (NSWindow) -> Void
    /// Nil unlocks with a Touch ID reason that names `source`.
    @ObservationIgnored var unlockVault: (@MainActor (VaultSession, String?) async -> Void)?
    let noteActivity: @MainActor () -> Void
    private var lockObserver: NSObjectProtocol?
    private var timeout: Task<Void, Never>?
    private var awaitingSelection = false
    private var offeredIDs: Set<String> = []
    let passkeyPanel = ChromePasskeyPanel()
    var hasNativePasskeyPanel: Bool { request?.mode == "passkey-get" && (request?.panel != nil || ceremonyPolicy.standalone) }
    /// A ceremony's own Touch ID or master password, still fresh. The unlock of this
    /// same ceremony counts. Signing and creating need it, and only this ceremony can set it.
    var verifiedAt: ContinuousClock.Instant?
    static let verificationLifetime: Duration = .seconds(60)
    /// Touch ID for a ceremony on an unlocked Vault, injectable for fixtures.
    @ObservationIgnored var verifyUserRequest: ((VaultSession, String?, VaultUnlockRequest) async -> Bool)?
    var userVerified: Bool {
        verifiedAt.map { $0.duration(to: .now) < Self.verificationLifetime } == true
    }
    /// The master password was picked in this presentation. Only this choice or an
    /// impossible Touch ID shows the password; a new presentation starts on Touch ID.
    var passkeyPasswordChosen = false
    /// Touch ID that ends by itself on screen starts again. Prompts that end this
    /// quickly count toward a stop at Try again, so a failing sensor never loops.
    static let quickTouchIDEnding: Duration = .seconds(2)
    var quickTouchIDEndings = 0
    var passkeyPasswordRevision = 0
    var confirmationID: String?
    var confirmationReply: CheckedContinuation<Bool, Never>?

    var iconTask: Task<Void, Never>?

    /// Chrome and connected apps use the same opt-in icon cache as the desktop.
    @ObservationIgnored var loginIconData: @MainActor (String, String) async -> Data? = { server, host in
        try? await WebsiteIconCache.shared.data(server: server, host: host)
    }

    @ObservationIgnored var requestLifetime: Duration = .seconds(115)
    @ObservationIgnored var authenticationPanel = AccessRequestPanel.shared
    /// The lock screen on this controller's vault, when it uses the app session.
    @ObservationIgnored var desktopUnlock: DesktopUnlock?
    var desktop: DesktopUnlock? { desktopUnlock ?? (vault === MacVaultCoordinator.shared.vault ? MacVaultCoordinator.shared.desktopUnlock : nil) }
    @ObservationIgnored var canAuthenticate: (LAContext) -> Bool = {
        $0.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }
    /// The request-aware boundary is injectable for public lifecycle fixtures.
    @ObservationIgnored var authenticateRequest: ((VaultSession, String?, VaultUnlockRequest) async -> Bool)?
    /// One prompt outlives the request (`requestLifetime`), so a visible panel
    /// never swaps its Touch ID control mid-ceremony. Hiding still retires it.
    @ObservationIgnored var authenticationLifetime: Duration = .seconds(120)
    var activeApproval: SSHApproval?
    var unlockRequest: VaultUnlockRequest? {
        didSet { unlockRequest?.isChromeUnlock = connection.allowedProtocol == .chromeBrowser }
    }
    private var unlocking = false

    static func unlockTitle(_ source: AccessRequester) -> String { "Unlock Vault for \(source.name)" }
    /// Test seams. Production reads matches and signs only through the SDK.
    @ObservationIgnored var loadPasskeys: ((BrowserPasskeyRequest) async throws -> [VaultPasskey])?
    @ObservationIgnored var assertPasskey: ((BrowserPasskeyRequest, VaultPasskey, @escaping @Sendable () async -> Bool) async throws -> String)?
    @ObservationIgnored var confirmDocument: (() async -> Bool)?
    /// Creation counterpart of `assertPasskey`: replaces the SDK registration and server save.
    @ObservationIgnored var createPasskey: ((BrowserPasskeyRequest, PasskeySaveChoice?, @escaping @Sendable () async -> Bool) async throws -> String?)?

    convenience init(connection: AuthenticatedConnection, registry: ConnectedAppRegistry = .shared, history: AccessHistory = .shared,
         input: FileHandle, output: FileHandle, vault: VaultSession,
         unlockVault: (@MainActor (VaultSession, String?) async -> Void)? = nil,
         noteActivity: @escaping @MainActor () -> Void = { MacVaultCoordinator.shared.activity() },
         presentWindow: @escaping @MainActor (NSWindow) -> Void = { window in
             MacPopupWindow.present(window)
         },
         onFinish: @escaping () -> Void) {
        self.init(connection: connection, registry: registry, history: history, transport: .socket(input, output),
                  vault: vault, unlockVault: unlockVault, noteActivity: noteActivity,
                  presentWindow: presentWindow, onFinish: onFinish)
    }

    init(connection: AuthenticatedConnection, registry: ConnectedAppRegistry, history: AccessHistory,
         transport: Transport, vault: VaultSession, unlockVault: (@MainActor (VaultSession, String?) async -> Void)? = nil,
         noteActivity: @escaping @MainActor () -> Void,
         presentWindow: @escaping @MainActor (NSWindow) -> Void, onFinish: @escaping () -> Void) {
        self.connection = connection; self.registry = registry
        self.recordAccess = history.recorder(for: connection.client)
        self.transport = transport; self.vault = vault; self.onFinish = onFinish
        self.presentWindow = presentWindow
        self.unlockVault = unlockVault; self.noteActivity = noteActivity
    }

    @ObservationIgnored var beginActivity: MacActivityAssertion.Begin = MacActivityAssertion.init(reason:)

    func start(activity: MacActivityAssertion? = nil) {
        guard case .socket(let input, _) = transport else { activity?.end(); return }
        let initial = activity ?? beginActivity("Handle Vault browser request")
        Task {
            defer { initial.end() }
            do {
                var payload = try await Task.detached { try ChromeFraming.read(from: input) }.value
                // Decode and wipe the frame before any UI or authentication wait.
                let decoded = try connection.decode(&payload)
                let available = vault?.checkExternalStatus() == true
                guard case .browser(let value) = decoded else { await startAppRequest(decoded); return }
                guard !["filter", "select", "panel-state", "panel-confirm"].contains(value.mode) else { finish(); return }
                request = value; requestID = value.id
                if value.mode.hasPrefix("passkey-") {
                    browserRequest = try BrowserPasskeyRequest(url: value.url, json: value.passkeyOptions ?? "", creating: value.mode == "passkey-create")
                }
                if value.mode == "ping" {
                    finish(response: ChromeFillResponse(id: value.id, status: "ready")); return
                }
                if value.mode == "status" {
                    finish(response: ChromeFillResponse(id: value.id, status: available ? "unlocked" : "locked")); return
                }
                if hasNativePasskeyPanel, let state = value.panel { passkeyPanel.update(state) }
                observeLockAndTimeout()
                // Later frames may only filter this unlocked request's login list or
                // select from it. EOF ends only this request.
                Task {
                    do {
                        while !finished {
                            var next = try await Task.detached { try ChromeFraming.read(from: input) }.value
                            let frame = beginActivity("Handle Vault browser selection")
                            defer { frame.end() }
                            guard case .browser(let selection) = try connection.decode(&next) else { finish(); return }
                            guard !finished, selection.isValid, selection.id == value.id, selection.url == value.url else { finish(); return }
                            if hasNativePasskeyPanel, let state = selection.panel,
                               ["panel-state", "panel-confirm"].contains(selection.mode) {
                                passkeyPanel.update(state)
                                if selection.mode == "panel-confirm" {
                                    guard selection.confirmation == confirmationID else { finish(); return }
                                    let accepted = passkeyPanel.state == state && state.activeTab && !state.minimized
                                    confirmationID = nil
                                    confirmationReply?.resume(returning: accepted); confirmationReply = nil
                                }
                                continue
                            }
                            if selection.mode == "filter" {
                                guard awaitingSelection, value.acceptsFilter(selection),
                                      offerSuggestions(for: value, frame: selection, in: vault) else { finish(); return }
                                continue
                            }
                            guard awaitingSelection, value.acceptsSelection(selection, offeredIDs: offeredIDs),
                                  let id = selection.selectedItemID, offeredIDs.contains(id) else { finish(); return }
                            guard let item = vault?.items.first(where: { $0.id == id }) else { finish(); return }
                            fill(item)
                        }
                    } catch { finish() }
                }
                // A hidden passkey panel can wait for its tab. Its incoming
                // frames and the unlock itself have their own activities.
                if hasNativePasskeyPanel && !available { initial.end() }
                await unlockIfAllowed(value.allowUnlock == true)
            } catch { finish(message: "Invalid browser request.") }
        }
    }

    func observeLockAndTimeout() {
        lockObserver = NotificationCenter.default.addObserver(forName: .vaultDidLock, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.finish(response: ChromeFillResponse(id: self.requestID ?? "", status: "locked"), outcome: .cancelled)
            }
        }
        timeout = Task {
            do {
                if let promptPermit { try await registry.limits.sleepUntil(promptPermit.deadline) }
                else { try await Task.sleep(for: requestLifetime) }
            } catch { return }
            if !Task.isCancelled { finish(message: "Request timed out.") }
        }
    }

    /// Reuse an unlocked session; native passkey requests own their authentication surface.
    func unlockIfAllowed(_ allowUnlock: Bool) async {
        if hasNativePasskeyPanel, !isConditional { passkeyPanel.show(controller: self) }

        // A creation request must confirm its destination even after unlocking.
        if request?.mode == "passkey-create", vault?.isUnlocked == true { showWindow() }
        if vault?.isUnlocked == true { await unlock() }
        else if allowUnlock {
            if request != nil, vault?.hasSavedVault == true { await unlock() }
            else if vault?.biometricEnabled == true { await unlock() }
            else { showWindow() }
        } else if isConditional {
            finishUnoffered()
        } else {
            finish(response: ChromeFillResponse(id: requestID ?? "", status: "locked"), outcome: .denied)
        }
    }

    /// Ends a conditional request that has nothing to offer. A locked Vault, no match and
    /// a failed lookup give Conn the same answer.
    private func finishUnoffered() {
        finish(response: ChromeFillResponse(id: requestID ?? "", status: "error",
            message: "Vault has no passkey to offer for this page.", error: "NotAllowedError"))
    }

    func unlock(password: String? = nil) async {
        guard !finished, !unlocking, let vault else { return }
        guard authorized else { finish(outcome: .cancelled); return }
        unlocking = true
        defer { unlocking = false }
        // A lock screen that is only listening for Touch ID is no work to wait 55 s
        // for: retire it so this request's panel takes the sensor over right away.
        let retiredDesktop = vault.busy && desktop?.listeningForTouchID == true
        if retiredDesktop { desktop?.cancel() }
        // Wait for an unlock that is already running: when it succeeds, this request
        // needs no prompt. A sync can also hold busy; resume when it releases it.
        let joiningUnlock = !retiredDesktop && vault.isUnlocking
        while vault.busy {
            await withCheckedContinuation { continuation in
                withObservationTracking { _ = vault.busy } onChange: {
                    Task { @MainActor in continuation.resume() }
                }
            }
        }
        guard !finished, authorized else { finish(outcome: .cancelled); return }
        // Vault can lock while this waits. That is no reason to prompt for a passive request.
        guard vault.isUnlocked || !isConditional else { finishUnoffered(); return }
        let interactiveUnlock = !vault.isUnlocked
        if !vault.isUnlocked, request != nil, unlockVault == nil {
            guard vault.prepareUnlockCache() else { showWindow(); return }
            guard await combinedUnlock(vault) else {
                if !finished { finish() }
                return
            }
        } else if !vault.isUnlocked {
            if joiningUnlock { showWindow(); return }
            if let unlockVault { await unlockVault(vault, password) }
            else {
                let owner = VaultUnlockRequest()
                owner.validate = { [weak self] in self?.finished == false && self?.authorized == true }
                unlockRequest = owner
                vault.observeLock(for: owner)
                let ok = await vault.unlock(password: password, reason: "unlock Vault for \(source.name)", request: owner)
                if !ok {
                    vault.stopObservingLock(for: owner)
                    owner.invalidate()
                    if unlockRequest === owner { unlockRequest = nil }
                }
            }
            let outcome: AccessOutcome = vault.isUnlocked ? .allowed : password == nil ? .cancelled : .failed
            recordAccess(.unlock, outcome)
            if vault.isUnlocked { noteActivity() }
        }
        if connection.allowedProtocol == .externalApp, vault.isUnlocked {
            guard await vault.awaitInitialSyncIfNeeded() else { finish(outcome: .cancelled); return }
        }
        // Offer the cached snapshot now. Delivery rechecks the reviewed item
        // and session even if the first background sync commits in between.
        guard !finished, !Task.isCancelled, authorized else { finish(outcome: .cancelled); return }
        if pickRequest != nil { showWindow(); return }
        if let loginRequest {
            if vault.isUnlocked { await respondLogin(loginRequest, vault: vault) }
            else { showWindow() }
            return
        }
        if let databaseRequest {
            if vault.isUnlocked { respondDatabase(databaseRequest, vault: vault) }
            else { showWindow() }
            return
        }
        guard vault.isUnlocked else {
            if isConditional { finishUnoffered() } else { showWindow() }
            return
        }
        guard let request else { finish(); return }
        if request.mode.hasPrefix("passkey-") {
            do {
                let web = try BrowserPasskeyRequest(url: request.url, json: request.passkeyOptions ?? "", creating: request.mode == "passkey-create")
                browserRequest = web
                if !web.creating {
                    passkeyLookup = .loading
                    let sessionAuthorized = try vault.passkeySessionAuthorization()
                    let revision: UUID
                    let keys: [VaultPasskey]
                    if let loadPasskeys {
                        revision = vault.authorizationGeneration
                        keys = try await loadPasskeys(web)
                    } else {
                        (keys, revision) = try await vault.browserPasskeys(web)
                    }
                    guard await sessionAuthorized(), !Task.isCancelled, authorized else {
                        finish(outcome: .cancelled)
                        return
                    }
                    completePasskeyLookup(keys, in: vault, revision: revision)
                }
                guard !finished else { return }
                if isConditional, browserPasskeys.isEmpty { finishUnoffered(); return }
                showWindow()
                // Preselect only when the ceremony has proof or can ask for it.
                // Without Touch ID, a passive offer still needs a native row click.
                if !web.creating, browserPasskeys.count == 1,
                   (unlockedByCeremony && userVerified) || (ceremonyPolicy.standalone && !isConditional) ||
                   (vault.biometricEnabled && canAuthenticate(LAContext())) {
                    signWhenShown(browserPasskeys[0])
                }
            } catch {
                guard !finished, !Task.isCancelled, !(error is CancellationError), authorized, vault.isUnlocked else {
                    finish(outcome: .cancelled)
                    return
                }
                if isConditional { finishUnoffered(); return }
                passkeyLookup = .failed
                passkeyFailed(ceremonyPolicy.standalone ? "Could not load this passkey request. Try again, or cancel."
                                            : "Could not load this passkey request. Try again or use another provider.")
            }
            return
        }
        guard vault.canReleaseCredentials() else { finish(outcome: .cancelled); return }
        if request.mode == "save-password", let save = request.save {
            if passwordSaveMatches.contains(where: { ExactPassword.equal($0.password, save.password) }) {
                finish(response: ChromeFillResponse(id: request.id, status: "unchanged")); return
            }
            showWindow(); return
        }
        observeOffer(in: vault, revision: vault.authorizationGeneration)
        if request.isList {
            window?.orderOut(nil)
            guard offerSuggestions(for: request, frame: request, in: vault) else { finish(outcome: .cancelled); return }
            if interactiveUnlock && request.allowUnlock == true {
                NSRunningApplication.runningApplications(withBundleIdentifier: "com.google.Chrome").first?.activate()
            }
        } else if let item = request.automaticItem(in: vault.items) { fill(item, userInitiated: !request.mode.hasPrefix("automatic-")) }
        else if request.mode == "automatic-code" { finish(message: "This login has no matching verification code. Choose a code with Vault.") }
        // No login, several, or one without a password. The browser opens its picker instead.
        else if request.mode == "automatic-login" { finish(response: ChromeFillResponse(id: request.id, status: "none")) }
        else { showWindow() }
    }

    /// Sends the rows for `frame` and offers exactly those rows for selection. Each filter
    /// frame replaces the earlier offer, its icons and its expiry.
    private func offerSuggestions(for request: ChromeFillRequest, frame: ChromeFillRequest, in vault: VaultSession?) -> Bool {
        guard let vault else { return false }
        let logins = request.mode == "list-login" ? request.inlineLogins(frame, in: vault.items) : nil
        let matches = logins?.matches ?? Array(request.groups(in: vault.items).exact.prefix(40))
        guard let suggestions = try? InlineLoginSearch.rows(matches, { item in
            ChromeFillResponse.Suggestion(id: item.id, name: String(decoding: item.name.utf8.prefix(80), as: UTF8.self),
                username: String(decoding: (request.fillMode == "card" ? CardFill.summary(item.card) : item.username ?? "").utf8.prefix(128), as: UTF8.self),
                related: false, recent: item.id == request.recentItemID)
        }) else { return false }
        iconTask?.cancel(); iconTask = nil
        // The rows show the items as they are now, so a selection is checked against now.
        reviewedItems = vault.itemRevisions
        offeredIDs = Set(suggestions.map(\.id))
        awaitingSelection = true
        timeout?.cancel()
        timeout = Task { try? await Task.sleep(for: .seconds(60)); if !Task.isCancelled { finish(message: "Suggestions expired. Focus the field again.") } }
        guard write(ChromeFillResponse(id: request.id, status: "suggestions", suggestions: suggestions,
                                       totalCount: logins?.total, narrowed: frame.field == "password" ? logins?.narrowed : nil)) else { return false }
        loadIcons(Array(matches.prefix(suggestions.count)), requestID: request.id)
        return true
    }

    #if VAULT_STUDIO
    var studioAction: (String) -> Void = { _ in }
    func studioPasskeyApproval(biometric: Bool) -> SSHApproval {
        SSHApproval(biometric: biometric, authorize: { [weak self] password, request in
            guard let self, let vault, password != nil else { return false }
            return await vault.unlock(password: password, request: request)
        }, revoke: { _ in })
    }
    #endif

    var passwordSaveMatches: [VaultItem] {
        guard let vault, let request, let save = request.save else { return [] }
        return vault.items.filter(save.request(request.url).matches)
    }

    func savePassword(_ choice: PasswordSaveChoice) {
        guard operationTask == nil, let vault, let request, let save = request.save else { return }
        operationTask = Task {
            let saved = await vault.savePassword(save.request(request.url), choice: choice)
            guard !finished, !Task.isCancelled else { return }
            if saved { finish(response: ChromeFillResponse(id: request.id, status: "saved")) }
            else { message = vault.error; operationTask = nil }
        }
    }
    func finish(message: String = "Filling cancelled.", response: ChromeFillResponse? = nil,
                outcome: AccessOutcome = .cancelled) {
        #if VAULT_STUDIO
        studioAction(response?.status == "ok" ? "Filled demo credential" : response?.status == "saved" ? "Saved demo password" : message)
        #endif
        guard !finished else { return }
        ChromeNativeHost.note("app: mode=\(request?.mode ?? loginRequest?.mode ?? databaseRequest?.mode ?? "?") reply=\(response?.status ?? "message") unlocked=\(vault?.isUnlocked == true) busy=\(vault?.busy == true)")
        unlockRequest?.endPresentation()
        finished = true
        // A page load that offered nothing asked the user nothing, so it leaves no entry.
        // A refused caller ends before `passkeyRequest` is set and still records its denial.
        let unoffered = isConditional && passkeyPanel.window == nil
        passkeyLookup = .finished
        confirmation = nil
        confirmationID = nil
        confirmationReply?.resume(returning: false); confirmationReply = nil
        passkeyPanel.close()
        if let approval = activeApproval {
            approval.cancel()
            if authenticationPanel.approval === approval { authenticationPanel.close() }
        }
        if !submittingPasskey { operationTask?.cancel() }
        operationTask = nil
        usingPasskey = false; browserPasskeys = []
        passkeyCancelled = false; unlockedByCeremony = false
        browserRequest = nil; timeout?.cancel(); iconTask?.cancel(); iconTask = nil
        var result = response ?? ChromeFillResponse(id: requestID ?? "", status: "cancelled", message: message)
        // Conn reads WebAuthn error names, not Chrome's cancelled, locked or fallback states.
        if ceremonyPolicy.standalone, result.status != "ok", result.error == nil {
            result = ChromeFillResponse(id: result.id, status: "error", message: result.message ?? message, error: "NotAllowedError")
        }
        window?.orderOut(nil)
        window?.contentView = nil; window = nil
        let sent = write(result)
        selectedPasskey = nil; reviewedItems.removeAll()
        offerRevision = nil
        selection = nil
        if let owner = unlockRequest {
            if !owner.continuesWithoutBrowser {
                if vault?.isUnlocking == true { vault?.cancelUnlock(owner) }
                vault?.stopObservingLock(for: owner)
                owner.invalidate()
            }
            unlockRequest = nil
        }
        vault = nil
        if let operation = releaseOperation, !unoffered {
            let success = result.status == "ok" || result.status == "paired"
            let decision: AccessOutcome = success ? (sent ? .allowed : .failed) : outcome
            recordAccess(operation, decision)
            if let promptPermit { registry.limits.end(promptPermit, outcome: decision) }
            if pairing != nil { registry.completePairing(self, approved: decision == .allowed) }
        }
        if let lockObserver { NotificationCenter.default.removeObserver(lockObserver) }
        if case .socket(let input, let output) = transport {
            shutdown(input.fileDescriptor, SHUT_RDWR)
            try? input.close(); try? output.close()
        }
        onFinish()
    }
    // Both transports call this after encoding, including for streamed lists
    // and results prepared before the window was torn down.
    func mayDeliver(_ response: ChromeFillResponse) -> Bool {
        guard response.credential != nil || response.passkey != nil || response.database != nil ||
              response.pickedDatabase != nil || response.databases != nil || response.suggestions != nil ||
              response.iconData != nil else { return true }
        guard let vault, offerRevision == nil || offerRevision == vault.authorizationGeneration else { return false }
        if connection.app != nil {
            guard let capability, registry.authorizes(connection, capability) else { return false }
        }
        if let id = response.iconItemID { return reviewed(id) && vault.checkExternalStatus() }
        if let id = response.itemID, offerRevision != nil, !reviewed(id) { return false }
        if let id = selectedPasskey?.info.cipherId, !reviewed(id) { return false }
        return vault.canReleaseCredentials()
    }

    @discardableResult func write(_ response: ChromeFillResponse) -> Bool {
        switch transport {
        case .socket(_, let output):
            do { try VaultLocalSocket.write(response, to: output) { self.mayDeliver(response) }; return true }
            catch { return false }
        case .xpc(let call): return call.reply(response)
        }
    }
    func windowShouldClose(_ sender: NSWindow) -> Bool { if !submittingPasskey { finish() }; return false }
    func resizeWindow(to size: CGSize) {
        guard size.height.isFinite, size.height > 0 else { return }
        // Apply outside SwiftUI's layout pass. Recheck ownership after a close,
        // and keep the panel's top edge stable as messages and choices change.
        DispatchQueue.main.async { [weak self] in
            guard let self, !self.finished, let window = self.window else { return }
            MacPopupWindow.fit(window, width: ChromeFillView.width, height: size.height)
            if self.pickRequest != nil, let screen = window.screen, !screen.visibleFrame.contains(window.frame) {
                window.center()
            }
            self.placeAtBrowserAnchor(window)
        }
    }

    /// Conn's creation window (and the unlock before it) opens at the top-right corner of the
    /// browser content, like the sign-in panel. No anchor, or one off every screen: it stays centred.
    private func placeAtBrowserAnchor(_ window: NSWindow) {
        guard ceremonyPolicy.standalone, let frame = ConnPasskeyPlacement.frame(anchor: passkeyRequest?.anchor,
            size: window.frame.size, screens: passkeyPanel.anchorScreens()) else { return }
        if ChromePasskeyPanel.needsMove(window.frame, to: frame) { window.setFrame(frame, display: false) }
    }

    func showWindow() {
        guard !finished else { return }
        if hasNativePasskeyPanel { passkeyPanel.show(controller: self); return }
        if window == nil {
            // The window takes the view's height, and follows it as the content changes.
            window = MacPopupWindow.make(width: ChromeFillView.width, delegate: self, rootView: ChromeFillView(controller: self),
                                         escape: ceremonyPolicy.standalone ? { [weak self] in self?.passkeyEscape() } : nil)
            if let window { placeAtBrowserAnchor(window) }
        }
        if let window { presentWindow(window) }
    }

}
