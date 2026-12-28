import AppKit
import Darwin
import Security

/// The app that asked Vault for access, with the commands between it and the request.
/// Shown in the request window, the Touch ID reason and Recent access. Display only:
/// a same-user process can choose its own parents, so this is never an authorization.
struct AccessRequester: Equatable, Sendable {
    var name: String
    var bundleIdentifier: String?
    /// The app bundle, or the executable when no app started the request.
    var path: String?
    /// Commands below the app, outermost first: ["git", "ssh"].
    var chain: [String] = []
    /// The SSH host, for the request window only. Never stored or logged. The sandbox hides
    /// other processes' arguments, so this is often nil.
    var destination: String?
    /// True when Vault could not trace the process and named the app in front instead.
    var guessed = false
    /// Forwarded SSH: this process/host describes only the local forwarding hop.
    var forwarding = false
    /// Artwork association only. Never used as identity or as an approval grant.
    var displayIconBundlePath: String?

    struct Signer: Codable, Equatable, Sendable {
        let teamID: String
        let signingIdentifier: String
        // Only a validated Apple platform binary may omit the team.
        var isApplePlatform: Bool { teamID.isEmpty }
        var isAppleSSH: Bool { isApplePlatform && ["com.apple.ssh", "com.apple.ssh-add"].contains(signingIdentifier) }

        static func validated(identifier: String, team: String?, platform: Int,
                              appleAnchor: () -> Bool) -> Signer? {
            guard !identifier.isEmpty else { return nil }
            if let team, !team.isEmpty { return Signer(teamID: team, signingIdentifier: identifier) }
            guard platform > 0, appleAnchor() else { return nil }
            return Signer(teamID: "", signingIdentifier: identifier)
        }
    }
    var signer: Signer?

    /// Display only. The signer always describes the socket peer.
    var sourceAppName: String? { signer?.isAppleSSH == true && path?.hasSuffix(".app") == true ? name : nil }

    static func sshPeer(pid: UInt32?, token: [UInt8]?,
                        verify: (Data) -> Signer? = verifiedSigner,
                        tracePeer: (pid_t) -> AccessRequester? = trace) -> AccessRequester {
        let unknown = AccessRequester(name: "An unverified SSH client")
        guard let pid, let peer = pid_t(exactly: pid), peer > 0,
              let token, token.count == MemoryLayout<audit_token_t>.size else { return unknown }
        let audit = token.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
        guard audit.val.5 == pid else { return unknown }
        let signature = verify(Data(token))
        var requester = unknown
        requester.signer = signature
        if let signature {
            requester.name = signature.isAppleSSH ? appleSSHName : signature.signingIdentifier
            requester.bundleIdentifier = signature.signingIdentifier
        }
        guard let context = tracePeer(peer), !context.guessed else { return requester }
        requester.chain = context.chain
        requester.destination = context.destination
        // resolve() puts the outermost app or command in name, outside chain.
        if signature?.isAppleSSH == true, let path = context.path, path.hasSuffix(".app") {
            requester.name = context.name
            requester.path = path
            requester.bundleIdentifier = context.bundleIdentifier
            requester.displayIconBundlePath = path
        } else if context.name != requester.name && (signature == nil || context.bundleIdentifier != signature?.signingIdentifier) {
            requester.chain.insert(context.name, at: 0)
        }
        return requester
    }

    static func verifiedSigner(_ audit: Data) -> Signer? {
        var peer: SecCode?, requirement: SecRequirement?, code: SecStaticCode?, information: CFDictionary?
        guard audit.count == MemoryLayout<audit_token_t>.size,
              SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: audit] as CFDictionary, [], &peer) == errSecSuccess,
              let peer, SecRequirementCreateWithString("anchor apple generic" as CFString, [], &requirement) == errSecSuccess,
              let requirement, SecCodeCheckValidity(peer, [], requirement) == errSecSuccess,
              SecCodeCopyStaticCode(peer, [], &code) == errSecSuccess, let code,
              SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess,
              let info = information as? [String: Any],
              let identifier = info[kSecCodeInfoIdentifier as String] as? String else { return nil }
        return Signer.validated(identifier: identifier, team: info[kSecCodeInfoTeamIdentifier as String] as? String,
                                platform: info[kSecCodeInfoPlatformIdentifier as String] as? Int ?? 0) {
            var apple: SecRequirement?
            guard SecRequirementCreateWithString("anchor apple" as CFString, [], &apple) == errSecSuccess,
                  let apple else { return false }
            return SecCodeCheckValidity(peer, [], apple) == errSecSuccess
        }
    }

    static let appleSSHName = "Apple ssh"
    /// Who signed the socket peer, when Vault verified it.
    var signerName: String? {
        signer.map { $0.isAppleSSH ? Self.appleSSHName : ($0.isApplePlatform ? "Apple" : "Team \($0.teamID)") }
    }

    /// "git › ssh · github.com"
    var detail: String? {
        if forwarding {
            let local = guessed ? "Local forwarding app could not be verified" : "Forwarded by \(name) on this Mac"
            let hop = destination.map { "First hop: \($0)" }
            return [local, hop, Self.forwardingLimit].compactMap { $0 }.joined(separator: "\n")
        }
        let commands = signer?.isAppleSSH == true && chain == ["ssh"] ? [] : chain
        let parts = [signerName, commands.isEmpty ? nil : commands.joined(separator: " › "), destination].compactMap { $0 }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }
    /// An app's icon. A command without an app has none; it shows a terminal tile.
    var icon: NSImage? {
        if let displayIconBundlePath { return NSWorkspace.shared.icon(forFile: displayIconBundlePath) }
        if let path { return path.hasSuffix(".app") ? NSWorkspace.shared.icon(forFile: path) : nil }
        return bundleIdentifier.flatMap { NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0) }
            .map { NSWorkspace.shared.icon(forFile: $0.path) }
    }

    static let vault = AccessRequester(name: "Vault", bundleIdentifier: Bundle.main.bundleIdentifier, path: Bundle.main.bundlePath)
    static let chrome = AccessRequester(name: "Google Chrome", bundleIdentifier: "com.google.Chrome")
    static let conn = AccessRequester(name: "Conn", bundleIdentifier: "dev.hardimpact.conn")
    static let safari = AccessRequester(name: "Safari", bundleIdentifier: "com.apple.Safari")
    /// The macOS passkey sheet (Safari and other apps). The provider is not told which app asked.
    static let passkeySheet = AccessRequester(name: "macOS passkey sheet")

    /// The app in front, for requests that arrive without a process.
    static func frontmost(guessed: Bool = true) -> AccessRequester? {
        guard let app = NSWorkspace.shared.frontmostApplication,
              app.bundleIdentifier != Bundle.main.bundleIdentifier else { return nil }
        return AccessRequester(name: app.localizedName ?? app.bundleIdentifier ?? "An app",
                               bundleIdentifier: app.bundleIdentifier, path: app.bundleURL?.path, guessed: guessed)
    }

    /// Traces `pid` to the app that started it. Falls back to the app in front.
    static func process(_ pid: pid_t?) -> AccessRequester {
        pid.flatMap(trace) ?? frontmost() ?? AccessRequester(name: "An unknown process", guessed: true)
    }

    /// Traces `pid` to the app that started it, or nil when the process is gone or hidden.
    static func trace(_ pid: pid_t) -> AccessRequester? {
        guard pid > 0 else { return nil }
        if let found = resolve(ProcessTable.ancestry(of: pid)) { return found }
        return NSRunningApplication(processIdentifier: pid).map {
            AccessRequester(name: $0.localizedName ?? "An app", bundleIdentifier: $0.bundleIdentifier, path: $0.bundleURL?.path)
        }
    }

    private static let quiet: Set<String> = ["zsh", "bash", "sh", "fish", "dash", "tcsh", "csh", "ksh", "nu", "login", "env", "sudo"]

    /// `ancestry` runs from the requesting process up to, not including, launchd.
    static func resolve(_ ancestry: [ProcessTable.Record], iconHome: URL? = ProcessTable.userHomeDirectory(),
                        iconApplication: (String) -> URL? = { NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0) }) -> AccessRequester? {
        guard !ancestry.isEmpty else { return nil }
        let appIndex = ancestry.firstIndex { $0.bundlePath != nil }
        var requester: AccessRequester
        let below: ArraySlice<ProcessTable.Record>
        if let appIndex, let bundle = ancestry[appIndex].bundlePath {
            let info = Bundle(path: bundle)
            let name = (info?.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
                ?? (info?.object(forInfoDictionaryKey: "CFBundleName") as? String)
                ?? URL(fileURLWithPath: bundle).deletingPathExtension().lastPathComponent
            requester = AccessRequester(name: name, bundleIdentifier: info?.bundleIdentifier, path: bundle)
            below = ancestry[..<appIndex]
        } else {
            // No app: a launchd job, cron, or a login over SSH. Name the outermost command.
            let top = ancestry.lastIndex { !quiet.contains($0.name) } ?? ancestry.count - 1
            requester = AccessRequester(name: displayName(ancestry[top].name), path: ancestry[top].path)
            requester.displayIconBundlePath = headlessIconBundle(
                name: ancestry[top].name, executablePath: ancestry[top].path,
                home: iconHome, application: iconApplication)?.path
            below = ancestry[..<top]
        }
        var chain: [String] = []
        for record in below.reversed() where !quiet.contains(record.name) {
            let name = displayName(record.name)
            if chain.last != name { chain.append(name) }
        }
        requester.chain = chain
        requester.destination = ancestry.first { $0.name == "ssh" }?.arguments.flatMap(sshDestination)
        return requester
    }

    /// Known agent binaries by product name. Display only, never identity.
    private static let productNames = ["claude": "Claude Code", "codex": "Codex"]

    /// A friendly process name: "claude.exe" → "Claude Code", "codex" → "Codex".
    /// A trailing ".exe" goes; other names stay as they are.
    static func displayName(_ process: String) -> String {
        var name = process
        if name.lowercased().hasSuffix(".exe"), name.count > 4 { name.removeLast(4) }
        return productNames[name.lowercased()] ?? name
    }

    /// The known per-user T3 layout plus Launch Services' bundle-ID lookup
    /// identifies artwork, not a trusted vendor or desktop-app identity.
    /// A short process name alone, or an executable elsewhere, never matches.
    static func headlessIconBundle(name: String, executablePath: String?,
                                   home: URL? = ProcessTable.userHomeDirectory(),
                                   application: (String) -> URL? = { NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0) }) -> URL? {
        guard name == "t3", let executablePath, let home else { return nil }
        let prefix = home.appendingPathComponent(".t3/headless/runtime/versions").path + "/"
        guard executablePath.hasPrefix(prefix) else { return nil }
        let parts = executablePath.dropFirst(prefix.count).split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, parts[1] == "t3",
              parts[0].range(of: #"^t3-[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?-darwin-(?:arm64|x64)$"#, options: .regularExpression) != nil,
              let app = application("com.t3tools.t3code"), app.isFileURL, app.pathExtension == "app" else { return nil }
        // NSWorkspace already looks up the exact registered bundle ID. Do not
        // require another sandbox-sensitive Info.plist read to use its icon URL.
        return app
    }

    /// The outermost `.app` in a path, so a helper app resolves to the app around it.
    static func appBundle(of path: String) -> String? {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false)
        guard let index = parts.firstIndex(where: { $0.hasSuffix(".app") }) else { return nil }
        return parts[...index].joined(separator: "/")
    }

    /// The host from an ssh command line: `ssh -o X=Y -p 22 git@github.com cmd` → "github.com".
    static func sshDestination(_ arguments: [String]) -> String? {
        let valued = Set("BbcDEeFIiJLlmOoPpQRSWw")
        var index = 1
        while index < arguments.count {
            let argument = arguments[index]
            if argument == "--" { index += 1; break }
            guard argument.hasPrefix("-"), argument.count > 1 else { break }
            let flags = Array(argument.dropFirst())
            if let position = flags.firstIndex(where: { valued.contains($0) }), position == flags.count - 1 { index += 1 }
            index += 1
        }
        guard index < arguments.count else { return nil }
        var host = arguments[index]
        if host.hasPrefix("ssh://") { host = URLComponents(string: host)?.host ?? "" }
        if let at = host.lastIndex(of: "@") { host = String(host[host.index(after: at)...]) }
        guard !host.isEmpty else { return nil }
        return String(host.prefix(80))
    }
}

/// Reads the process table. In the App Sandbox, sysctl gives every process's short name and
/// parent, while executable paths and arguments are readable only for Vault's own children.
/// Apps come from Launch Services instead. Callers treat an empty ancestry as unknown.
enum ProcessTable {
    /// Foundation's home can be the app's sandbox container. The POSIX user's
    /// directory is only a display-path prefix; this grants no filesystem access.
    static func userHomeDirectory() -> URL? {
        var entry = passwd()
        var found: UnsafeMutablePointer<passwd>?
        var buffer = [CChar](repeating: 0, count: 16_384)
        let status = getpwuid_r(getuid(), &entry, &buffer, buffer.count, &found)
        guard status == 0, found != nil, let directory = entry.pw_dir else { return nil }
        return URL(fileURLWithPath: String(cString: directory), isDirectory: true)
    }

    struct Record: Equatable, Sendable {
        var pid: pid_t
        var name: String
        var path: String?
        var arguments: [String]?
        /// The outermost app around this process, when it is one.
        var bundlePath: String?

        init(pid: pid_t, name: String, path: String? = nil, arguments: [String]? = nil, bundlePath: String? = nil) {
            self.pid = pid; self.name = name; self.path = path; self.arguments = arguments
            self.bundlePath = bundlePath ?? path.flatMap(AccessRequester.appBundle(of:))
        }
    }

    static func ancestry(of pid: pid_t, limit: Int = 32) -> [Record] {
        var records: [Record] = []
        var current = pid
        while current > 1, records.count < limit, let info = info(current) {
            let path = executablePath(current)
            let name = path.map { URL(fileURLWithPath: $0).lastPathComponent } ?? info.name
            let app = NSRunningApplication(processIdentifier: current)?.bundleURL.flatMap { AccessRequester.appBundle(of: $0.path) }
            records.append(Record(pid: current, name: name, path: path,
                                  arguments: name == "ssh" ? arguments(current) : nil, bundlePath: app))
            guard info.parent != current else { break }
            current = info.parent
        }
        return records
    }

    static func info(_ pid: pid_t) -> (name: String, parent: pid_t)? {
        var process = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var name: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard sysctl(&name, 4, &process, &size, nil, 0) == 0, size > 0 else { return nil }
        let command = withUnsafeBytes(of: process.kp_proc.p_comm) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
        return (command, process.kp_eproc.e_ppid)
    }

    static func executablePath(_ pid: pid_t) -> String? {
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return nil }
        return String(decoding: buffer.prefix(Int(length)).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    /// `KERN_PROCARGS2`: argc, the executable path, padding, then argc arguments.
    static func arguments(_ pid: pid_t) -> [String]? {
        var name: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&name, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return nil }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&name, 3, &buffer, &size, nil, 0) == 0 else { return nil }
        return parseArguments(Array(buffer.prefix(size)))
    }

    static func parseArguments(_ buffer: [UInt8]) -> [String]? {
        guard buffer.count > 4 else { return nil }
        let count = buffer.prefix(4).withUnsafeBytes { Int($0.loadUnaligned(as: Int32.self)) }
        guard count > 0, count < 4096 else { return nil }
        var index = 4
        while index < buffer.count, buffer[index] != 0 { index += 1 }    // executable path
        while index < buffer.count, buffer[index] == 0 { index += 1 }    // padding
        var arguments: [String] = []
        while arguments.count < count, index < buffer.count {
            let end = buffer[index...].firstIndex(of: 0) ?? buffer.count
            arguments.append(String(decoding: buffer[index..<end], as: UTF8.self))
            index = end + 1
        }
        return arguments.count == count ? arguments : nil
    }
}
