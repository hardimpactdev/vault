import AppKit
import Darwin
import Foundation
import Observation

/// Watches the on-disk `.app` bundle's `Contents/Info.plist` for silent atomic updates
/// installed by Orbit (`macos.app_install`) and offers a sandbox-safe, user-initiated relaunch.
///
/// Design constraints:
/// - Captures the canonical `.app` bundle path and launch-time `VaultCommit` (40-hex lowercase SHA)
///   once at startup before any `rename(2)` replacement can relocate the running bundle.
/// - Completely inert in dev/Xcode/unversioned/Studio builds where `VaultCommit` is absent or invalid.
/// - Refuses symlinked `.app`, `Contents/`, or `Contents/Info.plist` entries via `lstat` + `realpath`.
/// - Never auto-relaunches. Relaunch uses `NSWorkspace.shared.openApplication(at:configuration:)`
///   with `createsNewApplicationInstance = true`, which is fully App Sandbox compatible.
@MainActor @Observable
final class UpdateWatcher {
    struct AvailableUpdate: Equatable, Sendable {
        let installURL: URL
        let commit: String
        let version: String?
        let build: String?

        var shortCommit: String { String(commit.prefix(7)) }

        var detailLabel: String {
            if let version, !version.isEmpty {
                return "v\(version) · \(shortCommit)"
            }
            return shortCommit
        }

        var tooltipLabel: String {
            "Update ready (\(detailLabel)) — Restart Vault to apply"
        }
    }

    struct BundleInfo: Equatable, Sendable {
        let commit: String
        let bundleIdentifier: String?
        let version: String?
        let build: String?
    }

    struct RunningBundle: Equatable, Sendable {
        let installURL: URL
        let commit: String
        let bundleIdentifier: String?
        let version: String?
    }

    static let defaultPollInterval: TimeInterval = 30

    private(set) var availableUpdate: AvailableUpdate?
    private(set) var isRelaunching = false
    private(set) var relaunchError: String?

    @ObservationIgnored let pollInterval: TimeInterval
    @ObservationIgnored private let runningBundleProvider: @Sendable () -> RunningBundle?
    @ObservationIgnored private let openApplication: @MainActor (URL, NSWorkspace.OpenConfiguration) async throws -> Void
    @ObservationIgnored private let terminateApplication: @MainActor () -> Void
    @ObservationIgnored private var pollTask: Task<Void, Never>?
    @ObservationIgnored private var runningBundle: RunningBundle?
    @ObservationIgnored private var active = false

    init(
        pollInterval: TimeInterval = UpdateWatcher.defaultPollInterval,
        runningBundleProvider: @escaping @Sendable () -> RunningBundle? = { UpdateWatcher.detectRunningBundle() },
        openApplication: @escaping @MainActor (URL, NSWorkspace.OpenConfiguration) async throws -> Void = { url, configuration in
            _ = try await NSWorkspace.shared.openApplication(at: url, configuration: configuration)
        },
        terminateApplication: @escaping @MainActor () -> Void = { NSApp.terminate(nil) }
    ) {
        self.pollInterval = max(1, pollInterval)
        self.runningBundleProvider = runningBundleProvider
        self.openApplication = openApplication
        self.terminateApplication = terminateApplication
    }

    deinit {
        pollTask?.cancel()
    }

    /// Starts periodic polling on a background task. No-op when the running app has no valid
    /// 40-character lowercase hex `VaultCommit` (dev, Xcode, Studio, or unversioned builds).
    func start() {
        guard !active else { return }
        guard let running = runningBundleProvider() else { return }
        active = true
        runningBundle = running
        let interval = pollInterval

        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                let isCurrent = self.map { $0.active && $0.runningBundle == running } ?? false
                guard isCurrent else { return }

                let update = await Self.performCheck(running: running)
                guard !Task.isCancelled else { return }

                if let self, self.active, self.runningBundle == running {
                    if self.availableUpdate != update {
                        self.availableUpdate = update
                    }
                } else {
                    return
                }

                do {
                    try await Task.sleep(for: .seconds(interval))
                } catch {
                    return
                }
            }
        }
    }

    /// Stops polling cleanly.
    func stop() {
        active = false
        runningBundle = nil
        pollTask?.cancel()
        pollTask = nil
    }

    /// Performs a single on-disk check off the main actor and updates `availableUpdate`.
    /// Intended for immediate refresh and deterministic unit tests.
    func checkNow() async {
        let running = runningBundle ?? runningBundleProvider()
        guard let running else {
            availableUpdate = nil
            return
        }
        let update = await Self.performCheck(running: running)
        if availableUpdate != update {
            availableUpdate = update
        }
    }

    /// Relaunches the verified on-disk bundle in a sandbox-safe manner after running `beforeTerminate`
    /// to stop Vault's single-instance listeners and lock the session cleanly.
    ///
    /// Never terminates the running app if verification or launch fails; instead surfaces an error
    /// and invokes `onFailure` so listeners can resume.
    func relaunch(
        beforeTerminate: @MainActor () async -> Void,
        onFailure: (@MainActor () -> Void)? = nil
    ) async {
        guard !isRelaunching, let update = availableUpdate else { return }
        isRelaunching = true
        relaunchError = nil

        let running = runningBundle ?? runningBundleProvider()
        let verified = await Self.verifyForRelaunch(running: running, update: update)

        guard let target = verified else {
            availableUpdate = nil
            isRelaunching = false
            relaunchError = "The updated Vault app is no longer available on disk."
            return
        }
        availableUpdate = target

        await beforeTerminate()

        let configuration = NSWorkspace.OpenConfiguration()
        configuration.createsNewApplicationInstance = true
        do {
            try await openApplication(target.installURL, configuration)
            stop()
            terminateApplication()
        } catch {
            isRelaunching = false
            relaunchError = "Could not restart Vault. Quit and reopen Vault from Applications."
            onFailure?()
        }
    }

    // MARK: - Off-Main Verification Dispatch

    /// Runs `checkForUpdate(running:)` on a detached `.utility` task so no `@MainActor`-isolated
    /// closure is ever invoked off the main actor under Swift 6 strict concurrency.
    nonisolated private static func performCheck(running: RunningBundle) async -> AvailableUpdate? {
        await Task.detached(priority: .utility) {
            checkForUpdate(running: running)
        }.value
    }

    /// Re-verifies the on-disk bundle off the main actor immediately before relaunch.
    nonisolated private static func verifyForRelaunch(
        running: RunningBundle?,
        update: AvailableUpdate
    ) async -> AvailableUpdate? {
        await Task.detached(priority: .utility) {
            if let running {
                return checkForUpdate(running: running)
            }
            guard let info = readVerifiedBundleInfo(at: update.installURL),
                  info.commit == update.commit else {
                return nil
            }
            return AvailableUpdate(
                installURL: update.installURL,
                commit: info.commit,
                version: info.version,
                build: info.build
            )
        }.value
    }

    // MARK: - Pure Verification Helpers

    /// Returns `true` iff `raw` is an exact 40-character lowercase hexadecimal Git commit SHA.
    nonisolated static func isValidCommitSHA(_ raw: String) -> Bool {
        let bytes = raw.utf8
        guard bytes.count == 40 else { return false }
        for byte in bytes {
            let isDigit = byte >= 0x30 && byte <= 0x39
            let isLowerHex = byte >= 0x61 && byte <= 0x66
            if !isDigit && !isLowerHex { return false }
        }
        return true
    }

    /// Captures the launch-time `.app` bundle path and validated `VaultCommit` from `bundle`.
    /// Returns `nil` for Studio builds, non-`.app` bundles, symlinked bundles, or builds without
    /// a valid 40-hex lowercase `VaultCommit`.
    nonisolated static func detectRunningBundle(bundle: Bundle = .main) -> RunningBundle? {
        #if VAULT_STUDIO
        return nil
        #else
        guard let info = bundle.infoDictionary,
              let rawCommit = info["VaultCommit"] as? String,
              isValidCommitSHA(rawCommit) else {
            return nil
        }
        let bundleURL = bundle.bundleURL.standardizedFileURL
        guard bundleURL.pathExtension == "app" else { return nil }
        guard let canonicalPath = verifyNonSymlinkDirectoryPath(bundleURL.path) else {
            return nil
        }
        let bundleIdentifier = (info["CFBundleIdentifier"] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let version = (info["CFBundleShortVersionString"] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return RunningBundle(
            installURL: URL(fileURLWithPath: canonicalPath, isDirectory: true),
            commit: rawCommit,
            bundleIdentifier: bundleIdentifier?.isEmpty == true ? nil : bundleIdentifier,
            version: version?.isEmpty == true ? nil : version
        )
        #endif
    }

    /// Re-reads `<bundleURL>/Contents/Info.plist` on disk after verifying via `lstat` and
    /// `realpath` that neither the bundle directory, `Contents/`, nor `Info.plist` is a symlink.
    nonisolated static func readVerifiedBundleInfo(at bundleURL: URL) -> BundleInfo? {
        guard bundleURL.pathExtension == "app" else { return nil }
        guard let canonicalBundle = verifyNonSymlinkDirectoryPath(bundleURL.path) else {
            return nil
        }

        let contentsPath = (canonicalBundle as NSString).appendingPathComponent("Contents")
        guard let canonicalContents = verifyNonSymlinkDirectoryPath(contentsPath),
              canonicalContents == contentsPath else {
            return nil
        }

        let plistPath = (canonicalContents as NSString).appendingPathComponent("Info.plist")
        guard let canonicalPlist = verifyNonSymlinkRegularFilePath(plistPath),
              canonicalPlist == plistPath else {
            return nil
        }

        guard let data = try? Data(contentsOf: URL(fileURLWithPath: canonicalPlist)),
              let rawObject = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let dict = rawObject as? [String: Any],
              let commit = dict["VaultCommit"] as? String,
              isValidCommitSHA(commit) else {
            return nil
        }

        let bundleIdentifier = trimmedNonEmpty(dict["CFBundleIdentifier"] as? String)
        let version = trimmedNonEmpty(dict["CFBundleShortVersionString"] as? String)
        let build = trimmedNonEmpty(dict["CFBundleVersion"] as? String)
        return BundleInfo(commit: commit, bundleIdentifier: bundleIdentifier, version: version, build: build)
    }

    /// Compares the on-disk bundle at `running.installURL` against the launch-time `running` state.
    /// Returns an `AvailableUpdate` iff the on-disk bundle is verified, matches `CFBundleIdentifier`
    /// (when known), and carries a different valid 40-hex lowercase `VaultCommit`.
    nonisolated static func checkForUpdate(running: RunningBundle) -> AvailableUpdate? {
        guard let onDisk = readVerifiedBundleInfo(at: running.installURL) else {
            return nil
        }
        if let expectedID = running.bundleIdentifier, onDisk.bundleIdentifier != expectedID {
            return nil
        }
        guard onDisk.commit != running.commit else {
            return nil
        }
        return AvailableUpdate(
            installURL: running.installURL,
            commit: onDisk.commit,
            version: onDisk.version,
            build: onDisk.build
        )
    }

    // MARK: - POSIX Path Verification

    /// Verifies `path` is a real directory (not a symlink) via `lstat`, and confirms `realpath`
    /// resolves to the exact canonical parent + leaf name (so the leaf itself was not redirected).
    nonisolated private static func verifyNonSymlinkDirectoryPath(_ path: String) -> String? {
        var st = stat()
        guard lstat(path, &st) == 0 else { return nil }
        let kind = st.st_mode & S_IFMT
        guard kind == S_IFDIR, kind != S_IFLNK else { return nil }
        guard let resolved = resolvedRealPath(path) else { return nil }
        let parent = (path as NSString).deletingLastPathComponent
        let leaf = (path as NSString).lastPathComponent
        guard let resolvedParent = resolvedRealPath(parent) else { return nil }
        let expected = (resolvedParent as NSString).appendingPathComponent(leaf)
        guard resolved == expected else { return nil }
        return resolved
    }

    /// Verifies `path` is a real regular file (not a symlink) via `lstat`, and confirms `realpath`
    /// resolves to the exact canonical parent + leaf name.
    nonisolated private static func verifyNonSymlinkRegularFilePath(_ path: String) -> String? {
        var st = stat()
        guard lstat(path, &st) == 0 else { return nil }
        let kind = st.st_mode & S_IFMT
        guard kind == S_IFREG, kind != S_IFLNK else { return nil }
        guard let resolved = resolvedRealPath(path) else { return nil }
        let parent = (path as NSString).deletingLastPathComponent
        let leaf = (path as NSString).lastPathComponent
        guard let resolvedParent = resolvedRealPath(parent) else { return nil }
        let expected = (resolvedParent as NSString).appendingPathComponent(leaf)
        guard resolved == expected else { return nil }
        return resolved
    }

    nonisolated private static func resolvedRealPath(_ path: String) -> String? {
        guard let cStr = realpath(path, nil) else { return nil }
        defer { free(cStr) }
        return String(cString: cStr)
    }

    nonisolated private static func trimmedNonEmpty(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }
}
