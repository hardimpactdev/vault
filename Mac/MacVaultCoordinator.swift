import AppKit
import Observation
import VaultCore

enum MacLockPolicy: String, CaseIterable, Identifiable {
    case appSwitch, fiveMinutes, fifteenMinutes, oneHour, explicitOnly
    var id: String { rawValue }
    var title: String {
        switch self {
        case .appSwitch: "When switching apps"
        case .fiveMinutes: "After 5 minutes"
        case .fifteenMinutes: "After 15 minutes"
        case .oneHour: "After 1 hour"
        case .explicitOnly: "Only when I lock Vault"
        }
    }
    var timeout: TimeInterval? {
        switch self {
        case .fiveMinutes: 300
        case .fifteenMinutes: 900
        case .oneHour: 3600
        case .appSwitch, .explicitOnly: nil
        }
    }
    func hasExpired(lastActivity: Date, now: Date) -> Bool {
        guard let timeout else { return false }
        return now.timeIntervalSince(lastActivity) >= timeout
    }
}

extension Notification.Name {
    static let vaultDidLock = Notification.Name("VaultDidLock")
}

/// The desktop window and authenticated browser broker use this one SDK session.
@MainActor @Observable
final class MacVaultCoordinator {
    static let shared = MacVaultCoordinator()
    static var isBackgroundLaunch: Bool { CommandLine.arguments.contains("--browser-session") || MacLaunchAtLogin.isLoginLaunch() }
    static var isTestHost: Bool { VaultSession.isTestHost }
    @ObservationIgnored var connectedAppsDidLock: (() -> Void)?
    @ObservationIgnored var prepareForRelaunch: (@MainActor () async -> Void)?
    @ObservationIgnored var recoverAfterFailedRelaunch: (@MainActor () -> Void)?
    let vault: VaultSession
    let updateWatcher: UpdateWatcher
    @ObservationIgnored let sshAgent: MacSSHAgent
    var activeSheetCount = 0
    @ObservationIgnored private(set) lazy var desktopUnlock = DesktopUnlock(vault: vault, didUnlock: { [weak self] in self?.activity() })
    var showPassword = false {
        didSet { if showPassword && !oldValue { desktopUnlock.requirePassword() } }
    }
    var showsPassword: Bool { desktopUnlock.approval?.mode == .password || showPassword || !vault.biometricEnabled || vault.cache == nil }
    var changingAccount = false
    var browserLaunchSuppressed: Bool
    var policy: MacLockPolicy {
        didSet {
            defaults?.set(policy.rawValue, forKey: "vault.mac.lockPolicy")
            checkTimeout()
        }
    }
    private var attemptedUnlock = false
    private let desktopActivationEnabled: Bool
    /// Set while Vault hands focus back to the app that asked for access, so that deactivation
    /// is not an app switch: a request window is not the user using Vault.
    var returningFocus = false
    private var isActive = false
    /// Whether Vault is the active app. A window's scene phase, a popup that
    /// closes and a vault that stops being busy all ask to activate, and none of
    /// them proves it: a request panel is key without activating Vault.
    @ObservationIgnored var applicationIsActive: () -> Bool = { MacVaultCoordinator.isTestHost || NSApp.isActive }
    private var lastActivity = Date.now
    private let defaults: UserDefaults?
    private var timer: Task<Void, Never>?
    private var eventMonitor: Any?
    private var observers: [NSObjectProtocol] = []
    private var started = false
    @ObservationIgnored private var automaticSyncTask: Task<Void, Never>?
    private let automaticSyncInterval: Duration

    /// The app's own session publishes verification-code suggestions to Apple's store, as on
    /// iOS; the Mac AutoFill extension fills them. Studio, test hosts and the public demo never
    /// write to the real store.
    static func publishesCodeSuggestions(testHost: Bool = isTestHost, demo: Bool? = nil) -> Bool {
        #if VAULT_STUDIO
        return false
        #else
        let isDemo: Bool
        if let demo {
            isDemo = demo
        } else {
            #if DEBUG
            isDemo = MacDemo.enabled
            #else
            isDemo = false
            #endif
        }
        return !testHost && !isDemo
        #endif
    }

    init(vault: VaultSession? = nil, defaults: UserDefaults? = MacVaultCoordinator.isTestHost ? nil : .standard, browserLaunch: Bool = MacVaultCoordinator.isBackgroundLaunch,
         automaticSyncEnabled: Bool? = nil, desktopActivationEnabled: Bool? = nil, automaticSyncInterval: Duration = .seconds(30),
         updateWatcher: UpdateWatcher = UpdateWatcher(), sshAgent: MacSSHAgent = .shared) {
        self.vault = vault ?? VaultSession(updatesAutoFillIndex: Self.publishesCodeSuggestions())
        self.updateWatcher = updateWatcher
        self.sshAgent = sshAgent
        var enableDesktop = desktopActivationEnabled ?? !Self.isTestHost
        #if DEBUG
        if MacDemo.enabled, desktopActivationEnabled == nil { enableDesktop = false }
        #endif
        self.desktopActivationEnabled = enableDesktop
        self.defaults = defaults
        self.browserLaunchSuppressed = browserLaunch
        self.policy = defaults?.string(forKey: "vault.mac.lockPolicy").flatMap(MacLockPolicy.init(rawValue:)) ?? .fifteenMinutes
        self.automaticSyncInterval = automaticSyncInterval
        // Injected/demo sessions and XCTest hosts remain offline unless a fixture opts in.
        var enableSync = automaticSyncEnabled ?? (vault == nil && !Self.isTestHost)
        #if DEBUG
        if MacDemo.enabled { enableSync = false }
        #endif
        self.vault.didLock = { [weak self] in self?.sessionLocked() }
        if enableSync {
            self.vault.unlockStateChanged = { [weak self] in self?.updateAutomaticSync() }
            updateAutomaticSync()
        }
    }

    deinit { automaticSyncTask?.cancel() }

    private func updateAutomaticSync() {
        guard vault.isUnlocked, !vault.isUnlocking else {
            automaticSyncTask?.cancel()
            automaticSyncTask = nil
            return
        }
        guard automaticSyncTask == nil else { return }
        // Capture the session, not its owner: releasing the coordinator cancels the loop.
        let vault = vault, interval = automaticSyncInterval
        vault.prepareInitialSync()
        automaticSyncTask = Task {
            // A lock can cancel a newly queued task before it first runs.
            guard !Task.isCancelled else { return }
            await vault.automaticSyncLoop(interval: interval)
        }
    }

    func start() {
        guard !started else { return }
        started = true
        eventMonitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown, .rightMouseDown, .scrollWheel, .mouseMoved]) { [weak self] event in
            self?.activity()
            return event
        }
        let workspace = NSWorkspace.shared.notificationCenter
        for name in [NSWorkspace.willSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
            observers.append(workspace.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor in self?.lock() }
            })
        }
        observers.append(DistributedNotificationCenter.default().addObserver(forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.lock() }
        })
        timer = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled else { return }
                self?.checkTimeout()
            }
        }
    }

    /// Only real input, explicit browser actions, or successful unlocking count.
    func activity(now: Date = .now) {
        lastActivity = now
    }

    func checkTimeout(now: Date = .now) {
        vault.checkForDurableChanges()
        if vault.isUnlocked && !vault.isUnlocking && policy.hasExpired(lastActivity: lastActivity, now: now) { lock() }
    }

    func lock() { vault.lock() }

    /// True while an unlock, sync, editor sheet, or external access/pairing request is active,
    /// so user-initiated update restarts wait until work settles.
    var isBusyForUpdate: Bool {
        vault.isUnlocking
            || vault.busy
            || vault.isSyncing
            || activeSheetCount > 0
            || AccessRequestPanel.shared.request != nil
            || !sshAgent.waiting.isEmpty
            || MacPopupWindow.ownsActivation
            || ConnectedAppRegistry.shared.pairingWindow != nil
            || ConnectedAppRegistry.shared.pairingController != nil
            || (NSApp?.windows.contains { $0.attachedSheet != nil } ?? false)
    }

    func restartForUpdate() {
        guard !isBusyForUpdate, !updateWatcher.isRelaunching, updateWatcher.availableUpdate != nil else { return }
        Task { @MainActor [weak self] in
            guard let self else { return }
            await self.updateWatcher.relaunch(
                beforeTerminate: { [weak self] in
                    guard let self else { return }
                    if let prepare = self.prepareForRelaunch {
                        await prepare()
                    } else {
                        self.lock()
                    }
                },
                onFailure: { [weak self] in
                    self?.recoverAfterFailedRelaunch?()
                }
            )
        }
    }

    private func sessionLocked() {
        MacClipboard.clearOwned()
        connectedAppsDidLock?()
        // Every lock ends here, also one that comes before the agent watches this session.
        sshAgent.vaultLocked()
        desktopUnlock.cancel()
        attemptedUnlock = true
        showPassword = false
        changingAccount = false
        desktopUnlock.locked(active: isActive)
        NotificationCenter.default.post(name: .vaultDidLock, object: self)
    }

    /// Locks and clears Recent only when sign-out goes ahead. With pending offline
    /// changes Vault stays unlocked and Settings shows why, as on iOS.
    func signOut(history: AccessHistory = .shared, clearLocalData: (() async throws -> Void)? = nil) async {
        await vault.signOut(beforeLock: { history.clear() }, clearLocalData: clearLocalData)
    }

    func startChangingAccount() {
        desktopUnlock.cancel()
        changingAccount = true
        showPassword = true
        if vault.cache != nil { vault.error = nil }
        vault.twoFactorProviders = []
    }

    func cancelChangingAccount() {
        changingAccount = false
        if vault.cache != nil { vault.error = nil }
        vault.twoFactorProviders = []
    }

    func activate(desktopIntent: Bool = false) {
        guard desktopActivationEnabled, !browserLaunchSuppressed,
              desktopIntent || !MacPopupWindow.ownsActivation else { return }
        // The lock screen asks for Touch ID only in the active app. Started behind
        // another app, the prompt can never be answered: it held the vault "unlocking"
        // for 55 s at a time, and the next browser request found that unlock in flight
        // (build 134: the passkey panel then showed the master password).
        guard desktopIntent || applicationIsActive() else { return }
        checkTimeout()
        if !isActive {
            vault.retryPendingIndexCleanup()
            attemptedUnlock = false
        }
        isActive = true
        if vault.isUnlocked { return }
        guard !changingAccount, vault.hasSavedVault else { return }
        let automatic = !attemptedUnlock
        attemptedUnlock = true
        if automatic { showPassword = false }
        desktopUnlock.activate(automatically: automatic)

    }

    func deactivate() {
        // Embedded desktop authentication must lose its permit on an actual
        // app switch. This retires only its owner, preserving external unlocks
        // and an already committed desktop transition through post-commit work.
        desktopUnlock.deactivate()
        isActive = false
        guard !vault.isUnlocking else { return }
        if returningFocus { returningFocus = false; attemptedUnlock = false; return }
        if policy == .appSwitch { lock() }
        attemptedUnlock = false
    }

    // Bringing the app forward is not always delivered as a Dock reopen event.
    // Clear background-launch suppression on real desktop activation as well.
    func desktopActivated() {
        guard !vault.isUnlocking, !MacPopupWindow.ownsActivation else { return }
        if browserLaunchSuppressed {
            browserLaunchSuppressed = false
            attemptedUnlock = false
        }
        activate()
    }

    func reopen() {
        browserLaunchSuppressed = false
        attemptedUnlock = false
        activate(desktopIntent: true)
    }
}
