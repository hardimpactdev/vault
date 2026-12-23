import AppKit
import XCTest
@testable import Vault

final class UpdateWatcherTests: XCTestCase {
    private let commitA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    private let commitB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    private let bundleID = "com.nckrtl.vault.mac"

    private func makeTempDirectory() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("vault-update-watcher-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        return dir
    }

    private func writeBundle(
        at bundleURL: URL,
        commit: String?,
        bundleIdentifier: String? = "com.nckrtl.vault.mac",
        version: String? = "0.36.6",
        build: String? = "139"
    ) throws {
        let contentsURL = bundleURL.appendingPathComponent("Contents", isDirectory: true)
        try FileManager.default.createDirectory(at: contentsURL, withIntermediateDirectories: true)
        var plist: [String: Any] = [
            "CFBundleExecutable": "Vault",
            "CFBundlePackageType": "APPL",
        ]
        if let commit { plist["VaultCommit"] = commit }
        if let bundleIdentifier { plist["CFBundleIdentifier"] = bundleIdentifier }
        if let version { plist["CFBundleShortVersionString"] = version }
        if let build { plist["CFBundleVersion"] = build }
        let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try data.write(to: contentsURL.appendingPathComponent("Info.plist"), options: .atomic)
    }

    private func canonicalURL(_ url: URL) throws -> URL {
        guard let resolved = realpath(url.path, nil) else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        defer { free(resolved) }
        return URL(fileURLWithPath: String(cString: resolved), isDirectory: true)
    }

    func testCommitSHAValidation() {
        XCTAssertTrue(UpdateWatcher.isValidCommitSHA("0123456789abcdef0123456789abcdef01234567"))
        XCTAssertTrue(UpdateWatcher.isValidCommitSHA(commitA))
        XCTAssertFalse(UpdateWatcher.isValidCommitSHA(""))
        XCTAssertFalse(UpdateWatcher.isValidCommitSHA("0123456789abcdef"))
        XCTAssertFalse(UpdateWatcher.isValidCommitSHA(commitA + "0"))
        XCTAssertFalse(UpdateWatcher.isValidCommitSHA("0123456789ABCDEF0123456789ABCDEF01234567"))
        XCTAssertFalse(UpdateWatcher.isValidCommitSHA("g" + String(repeating: "a", count: 39)))
        XCTAssertFalse(UpdateWatcher.isValidCommitSHA(" " + String(repeating: "a", count: 39)))
    }

    @MainActor func testMissingOrInvalidVaultCommitIsNoOp() async throws {
        let dir = try makeTempDirectory()
        let unversioned = dir.appendingPathComponent("Vault.app", isDirectory: true)
        try writeBundle(at: unversioned, commit: nil)
        XCTAssertNil(UpdateWatcher.readVerifiedBundleInfo(at: unversioned))

        let invalid = dir.appendingPathComponent("VaultInvalid.app", isDirectory: true)
        try writeBundle(at: invalid, commit: "NOT-A-VALID-COMMIT")
        XCTAssertNil(UpdateWatcher.readVerifiedBundleInfo(at: invalid))

        let watcher = UpdateWatcher(runningBundleProvider: { nil })
        watcher.start()
        await watcher.checkNow()
        XCTAssertNil(watcher.availableUpdate)
        watcher.stop()
    }

    @MainActor func testDetectsUpdateAndClearsOnRollback() async throws {
        let dir = try makeTempDirectory()
        let appURL = dir.appendingPathComponent("Vault.app", isDirectory: true)
        try writeBundle(at: appURL, commit: commitA, bundleIdentifier: bundleID, version: "0.36.6", build: "139")
        let canonicalApp = try canonicalURL(appURL)

        let running = UpdateWatcher.RunningBundle(
            installURL: canonicalApp,
            commit: commitA,
            bundleIdentifier: bundleID,
            version: "0.36.6"
        )
        let watcher = UpdateWatcher(runningBundleProvider: { running })

        await watcher.checkNow()
        XCTAssertNil(watcher.availableUpdate)

        // Simulate Orbit atomic on-disk replacement with a new commit & version.
        try writeBundle(at: appURL, commit: commitB, bundleIdentifier: bundleID, version: "0.37.0", build: "140")
        await watcher.checkNow()
        let update = try XCTUnwrap(watcher.availableUpdate)
        XCTAssertEqual(update.installURL, canonicalApp)
        XCTAssertEqual(update.commit, commitB)
        XCTAssertEqual(update.version, "0.37.0")
        XCTAssertEqual(update.build, "140")
        XCTAssertEqual(update.shortCommit, "bbbbbbb")
        XCTAssertEqual(update.detailLabel, "v0.37.0 · bbbbbbb")

        // Simulate rollback back to running commit.
        try writeBundle(at: appURL, commit: commitA, bundleIdentifier: bundleID, version: "0.36.6", build: "139")
        await watcher.checkNow()
        XCTAssertNil(watcher.availableUpdate)
    }

    @MainActor func testStartPollsInBackgroundWithoutMainActorIsolationTrap() async throws {
        let dir = try makeTempDirectory()
        let appURL = dir.appendingPathComponent("Vault.app", isDirectory: true)
        try writeBundle(at: appURL, commit: commitB, bundleIdentifier: bundleID, version: "0.37.0", build: "140")
        let canonicalApp = try canonicalURL(appURL)

        let running = UpdateWatcher.RunningBundle(
            installURL: canonicalApp,
            commit: commitA,
            bundleIdentifier: bundleID,
            version: "0.36.6"
        )
        let watcher = UpdateWatcher(pollInterval: 1, runningBundleProvider: { running })
        defer { watcher.stop() }

        watcher.start()

        let deadline = ContinuousClock.now + .seconds(5)
        while watcher.availableUpdate == nil && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(25))
        }

        let detected = try XCTUnwrap(
            watcher.availableUpdate,
            "start() background poll loop must populate availableUpdate without trapping on Swift 6 actor isolation"
        )
        XCTAssertEqual(detected.installURL, canonicalApp)
        XCTAssertEqual(detected.commit, commitB)
        XCTAssertEqual(detected.version, "0.37.0")
        XCTAssertEqual(detected.build, "140")

        // Verify checkNow() works off-main while polling is active.
        try writeBundle(at: appURL, commit: commitA, bundleIdentifier: bundleID, version: "0.36.6", build: "139")
        await watcher.checkNow()
        XCTAssertNil(watcher.availableUpdate)

        // Verify a subsequent background poll tick detects a new update after sleeping.
        try writeBundle(at: appURL, commit: commitB, bundleIdentifier: bundleID, version: "0.37.1", build: "141")
        let secondTickDeadline = ContinuousClock.now + .seconds(5)
        while watcher.availableUpdate?.build != "141" && ContinuousClock.now < secondTickDeadline {
            try await Task.sleep(for: .milliseconds(25))
        }
        XCTAssertEqual(watcher.availableUpdate?.commit, commitB)
        XCTAssertEqual(watcher.availableUpdate?.version, "0.37.1")
        XCTAssertEqual(watcher.availableUpdate?.build, "141")

        watcher.stop()
    }

    @MainActor func testRejectsMismatchedBundleIdentifierAndInvalidOnDiskCommit() async throws {
        let dir = try makeTempDirectory()
        let appURL = dir.appendingPathComponent("Vault.app", isDirectory: true)
        try writeBundle(at: appURL, commit: commitB, bundleIdentifier: "com.example.other", version: "0.37.0", build: "140")
        let canonicalApp = try canonicalURL(appURL)

        let running = UpdateWatcher.RunningBundle(
            installURL: canonicalApp,
            commit: commitA,
            bundleIdentifier: bundleID,
            version: "0.36.6"
        )
        XCTAssertNil(UpdateWatcher.checkForUpdate(running: running))

        try writeBundle(at: appURL, commit: commitB.uppercased(), bundleIdentifier: bundleID, version: "0.37.0", build: "140")
        XCTAssertNil(UpdateWatcher.checkForUpdate(running: running))
    }

    func testRejectsSymlinksAtBundleContentsAndInfoPlist() throws {
        let dir = try makeTempDirectory()

        // Real bundle target for symlink attacks.
        let realApp = dir.appendingPathComponent("RealVault.app", isDirectory: true)
        try writeBundle(at: realApp, commit: commitB, bundleIdentifier: bundleID, version: "0.37.0", build: "140")
        XCTAssertEqual(UpdateWatcher.readVerifiedBundleInfo(at: realApp)?.commit, commitB)

        // 1. Symlinked .app bundle.
        let symlinkedApp = dir.appendingPathComponent("SymlinkVault.app", isDirectory: true)
        try FileManager.default.createSymbolicLink(at: symlinkedApp, withDestinationURL: realApp)
        XCTAssertNil(UpdateWatcher.readVerifiedBundleInfo(at: symlinkedApp))

        // 2. Symlinked Contents directory.
        let linkedContentsApp = dir.appendingPathComponent("LinkedContents.app", isDirectory: true)
        try FileManager.default.createDirectory(at: linkedContentsApp, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(
            at: linkedContentsApp.appendingPathComponent("Contents"),
            withDestinationURL: realApp.appendingPathComponent("Contents")
        )
        XCTAssertNil(UpdateWatcher.readVerifiedBundleInfo(at: linkedContentsApp))

        // 3. Symlinked Info.plist file.
        let linkedPlistApp = dir.appendingPathComponent("LinkedPlist.app", isDirectory: true)
        let linkedPlistContents = linkedPlistApp.appendingPathComponent("Contents", isDirectory: true)
        try FileManager.default.createDirectory(at: linkedPlistContents, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(
            at: linkedPlistContents.appendingPathComponent("Info.plist"),
            withDestinationURL: realApp.appendingPathComponent("Contents/Info.plist")
        )
        XCTAssertNil(UpdateWatcher.readVerifiedBundleInfo(at: linkedPlistApp))
    }

    @MainActor func testRelaunchStopsListenersLaunchesNewInstanceAndTerminates() async throws {
        let dir = try makeTempDirectory()
        let appURL = dir.appendingPathComponent("Vault.app", isDirectory: true)
        try writeBundle(at: appURL, commit: commitB, bundleIdentifier: bundleID, version: "0.37.0", build: "140")
        let canonicalApp = try canonicalURL(appURL)

        let running = UpdateWatcher.RunningBundle(
            installURL: canonicalApp,
            commit: commitA,
            bundleIdentifier: bundleID,
            version: "0.36.6"
        )

        var events: [String] = []
        var openedURL: URL?
        var createdNewInstance = false

        let watcher = UpdateWatcher(
            runningBundleProvider: { running },
            openApplication: { url, config in
                events.append("open")
                openedURL = url
                createdNewInstance = config.createsNewApplicationInstance
            },
            terminateApplication: {
                events.append("terminate")
            }
        )

        await watcher.checkNow()
        XCTAssertNotNil(watcher.availableUpdate)

        await watcher.relaunch(
            beforeTerminate: { events.append("beforeTerminate") },
            onFailure: { events.append("failure") }
        )

        XCTAssertEqual(events, ["beforeTerminate", "open", "terminate"])
        XCTAssertEqual(openedURL, canonicalApp)
        XCTAssertTrue(createdNewInstance)
        XCTAssertNil(watcher.relaunchError)
    }

    @MainActor func testRelaunchFailureDoesNotTerminateAndRecovers() async throws {
        let dir = try makeTempDirectory()
        let appURL = dir.appendingPathComponent("Vault.app", isDirectory: true)
        try writeBundle(at: appURL, commit: commitB, bundleIdentifier: bundleID, version: "0.37.0", build: "140")
        let canonicalApp = try canonicalURL(appURL)

        let running = UpdateWatcher.RunningBundle(
            installURL: canonicalApp,
            commit: commitA,
            bundleIdentifier: bundleID,
            version: "0.36.6"
        )

        var terminated = false
        var recovered = false
        struct LaunchFailed: Error {}

        let watcher = UpdateWatcher(
            runningBundleProvider: { running },
            openApplication: { _, _ in throw LaunchFailed() },
            terminateApplication: { terminated = true }
        )

        await watcher.checkNow()
        await watcher.relaunch(
            beforeTerminate: {},
            onFailure: { recovered = true }
        )

        XCTAssertFalse(terminated)
        XCTAssertTrue(recovered)
        XCTAssertFalse(watcher.isRelaunching)
        XCTAssertNotNil(watcher.relaunchError)
    }

    @MainActor func testRelaunchRefusesSymlinkSwapBeforeClick() async throws {
        let dir = try makeTempDirectory()
        let appURL = dir.appendingPathComponent("Vault.app", isDirectory: true)
        let decoyURL = dir.appendingPathComponent("Decoy.app", isDirectory: true)
        try writeBundle(at: appURL, commit: commitB, bundleIdentifier: bundleID, version: "0.37.0", build: "140")
        try writeBundle(at: decoyURL, commit: commitB, bundleIdentifier: bundleID, version: "0.37.0", build: "140")
        let canonicalApp = try canonicalURL(appURL)

        let running = UpdateWatcher.RunningBundle(
            installURL: canonicalApp,
            commit: commitA,
            bundleIdentifier: bundleID,
            version: "0.36.6"
        )

        var ranBeforeTerminate = false
        var launched = false
        var terminated = false
        let watcher = UpdateWatcher(
            runningBundleProvider: { running },
            openApplication: { _, _ in launched = true },
            terminateApplication: { terminated = true }
        )

        await watcher.checkNow()
        XCTAssertNotNil(watcher.availableUpdate)

        // Replace Vault.app with a symlink before user clicks restart.
        try FileManager.default.removeItem(at: appURL)
        try FileManager.default.createSymbolicLink(at: appURL, withDestinationURL: decoyURL)

        await watcher.relaunch(beforeTerminate: { ranBeforeTerminate = true })

        XCTAssertFalse(ranBeforeTerminate)
        XCTAssertFalse(launched)
        XCTAssertFalse(terminated)
        XCTAssertNil(watcher.availableUpdate)
        XCTAssertFalse(watcher.isRelaunching)
        XCTAssertNotNil(watcher.relaunchError)
    }

    @MainActor func testCoordinatorBusyForUpdateBlocksRestartDuringActiveWork() async throws {
        let dir = try makeTempDirectory()
        let appURL = dir.appendingPathComponent("Vault.app", isDirectory: true)
        try writeBundle(at: appURL, commit: commitB, bundleIdentifier: bundleID, version: "0.37.0", build: "140")
        let canonicalApp = try canonicalURL(appURL)

        let running = UpdateWatcher.RunningBundle(
            installURL: canonicalApp,
            commit: commitA,
            bundleIdentifier: bundleID,
            version: "0.36.6"
        )
        var launched = false
        let watcher = UpdateWatcher(
            runningBundleProvider: { running },
            openApplication: { _, _ in launched = true },
            terminateApplication: {}
        )
        await watcher.checkNow()
        XCTAssertNotNil(watcher.availableUpdate)

        let vault = isolatedVaultSession()
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false, updateWatcher: watcher)
        XCTAssertFalse(coordinator.isBusyForUpdate)

        vault.busy = true
        XCTAssertTrue(coordinator.isBusyForUpdate)
        coordinator.restartForUpdate()
        try? await Task.sleep(for: .milliseconds(50))
        XCTAssertFalse(launched)
        vault.busy = false
        XCTAssertFalse(coordinator.isBusyForUpdate)

        coordinator.activeSheetCount = 1
        XCTAssertTrue(coordinator.isBusyForUpdate)
        coordinator.restartForUpdate()
        try? await Task.sleep(for: .milliseconds(50))
        XCTAssertFalse(launched)
        coordinator.activeSheetCount = 0
        XCTAssertFalse(coordinator.isBusyForUpdate)
    }

    @MainActor func testSSHAgentRestartsCleanlyAfterStopDuringFailedRelaunchRecovery() async throws {
        // Keep the socket path short for sun_path limits (~104 bytes on macOS).
        let shortDir = URL(fileURLWithPath: "/tmp/vault-ssh-restart-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: shortDir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: shortDir) }
        let sockPath = shortDir.appendingPathComponent("a.sock").path

        let session = isolatedVaultSession()
        let agent = MacSSHAgent()
        agent.session = session
        agent.socketPathProvider = { sockPath }
        addTeardownBlock { Task { @MainActor in agent.stop() } }

        // Start enabled agent via startDemo() (does not touch UserDefaults).
        agent.startDemo()
        XCTAssertTrue(agent.isRunning)
        XCTAssertTrue(FileManager.default.fileExists(atPath: sockPath))

        // Simulate prepareForRelaunch stopping the SSH agent, followed by failed launch recovery calling start().
        let dir = try makeTempDirectory()
        let appURL = dir.appendingPathComponent("Vault.app", isDirectory: true)
        try writeBundle(at: appURL, commit: commitB, bundleIdentifier: bundleID, version: "0.37.0", build: "140")
        let canonicalApp = try canonicalURL(appURL)

        let running = UpdateWatcher.RunningBundle(
            installURL: canonicalApp,
            commit: commitA,
            bundleIdentifier: bundleID,
            version: "0.36.6"
        )
        struct LaunchFailed: Error {}
        var terminated = false
        let watcher = UpdateWatcher(
            runningBundleProvider: { running },
            openApplication: { _, _ in throw LaunchFailed() },
            terminateApplication: { terminated = true }
        )

        await watcher.checkNow()
        await watcher.relaunch(
            beforeTerminate: {
                agent.stop()
                XCTAssertFalse(agent.isRunning)
            },
            onFailure: {
                agent.start()
            }
        )

        XCTAssertFalse(terminated)
        XCTAssertTrue(agent.isRunning, "Enabled MacSSHAgent must re-launch when start() is called after stop()")
        XCTAssertTrue(FileManager.default.fileExists(atPath: sockPath))

        agent.stop()
        XCTAssertFalse(agent.isRunning)
    }
}
