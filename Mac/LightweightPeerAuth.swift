import Darwin
import Foundation
import LightweightCodeRequirements
import Security
import XPC

/// This is deliberately not a caller-supplied list of categories.
enum AllowedValidationCategories: Sendable {
    case release
    #if DEBUG
    case includingDevelopment
    #endif

    var constraint: ValidationCategory {
        switch self {
        case .release: .in(.developerID, .appStore)
        #if DEBUG
        case .includingDevelopment: .in(.developerID, .appStore, .development)
        #endif
        }
    }
}

/// A pairing is pinned to the exact category the kernel validated. Release
/// cannot decode a development registration from a Debug defaults domain.
enum PeerCategory: String, Codable, CaseIterable, Sendable {
    case developerID = "Developer ID", appStore = "App Store"
    #if DEBUG
    case development = "Development"
    #endif

    var constraint: ValidationCategory {
        switch self {
        case .developerID: ValidationCategory(.developerID)
        case .appStore: ValidationCategory(.appStore)
        #if DEBUG
        case .development: ValidationCategory(.development)
        #endif
        }
    }

    func requirement(team: String, signingID: String) throws -> ProcessCodeRequirement {
        #if DEBUG
        if self == .development {
            return try ProcessCodeRequirement.allOf {
                TeamIdentifier(team)
                SigningIdentifier(signingID)
                constraint
            }
        }
        #endif
        return try ProcessCodeRequirement.allOf {
            TeamIdentifier(team)
            SigningIdentifier(signingID)
            constraint
            ProcessCodeSigningFlags.isSuperset(of: .isHardenedRuntimeEnforced)
        }
    }
}

struct VerifiedPeerIdentity: Equatable, Sendable {
    let teamIdentifier: String
    let signingIdentifier: String
}

enum PeerAuthError: Error, Equatable {
    case unavailable, unsigned, wrongIdentifier, interpreter, invalidRequirement, untrusted
}

enum LightweightPeerAuth {
    static func isChrome(_ token: audit_token_t) -> Bool {
        if case .success = verifyPeer(auditToken: token, expectedTeam: "EQHXZ8M8AV",
                                      expectedSigningID: "com.google.Chrome") { return true }
        return false
    }

    private static let interpreters: Set<String> = [
        "sh", "bash", "zsh", "dash", "csh", "tcsh", "fish", "ksh", "python", "python3",
        "node", "nodejs", "bun", "deno", "ruby", "perl", "php", "osascript", "java", "swift", "expect", "swift-frontend", "electron", "lua", "tclsh", "pwsh", "jsc", "xcrun", "env", "pypy", "javaw"
    ]

    // Also cover identifiers like com.apple.sh and versioned tools like python3.13.
    static func isInterpreter(_ value: String) -> Bool {
        let name = (value as NSString).lastPathComponent.lowercased()
        let stem = name.replacingOccurrences(of: #"[0-9]+(\.[0-9]+)*$"#, with: "", options: .regularExpression)
        let leaf = stem.split(separator: ".").last.map(String.init) ?? stem
        return interpreters.contains(name) || interpreters.contains(leaf)
    }

    static func requirement(team: String, signingID: String,
                            allowedCategories: AllowedValidationCategories = .release) throws -> ProcessCodeRequirement {
        guard !team.isEmpty, !signingID.isEmpty, !team.utf8.contains(0), !signingID.utf8.contains(0) else {
            throw PeerAuthError.invalidRequirement
        }
        guard !isInterpreter(signingID) else { throw PeerAuthError.interpreter }
        return try ProcessCodeRequirement.allOf {
            TeamIdentifier(team)
            SigningIdentifier(signingID)
            allowedCategories.constraint
        }
    }

    static func xpcPeerRequirement(team: String, signingID: String,
                                   allowedCategories: AllowedValidationCategories = .release) throws -> XPCPeerRequirement {
        .codeRequirement(try requirement(team: team, signingID: signingID, allowedCategories: allowedCategories))
    }

    static func verifyXPCMessageSender(_ message: XPCReceivedMessage, team: String, signingID: String,
                                       allowedCategories: AllowedValidationCategories = .release) -> Bool {
        guard let rule = try? xpcPeerRequirement(team: team, signingID: signingID, allowedCategories: allowedCategories)
        else { return false }
        return message.senderSatisfies(rule)
    }

    // Discovery and an open pairing window do not know the team yet. The
    // session filter alone never admits a request or authenticates a claim.
    static func discoveryGate(_ categories: AllowedValidationCategories) throws -> XPCPeerRequirement {
        .codeRequirement(try ProcessCodeRequirement.allOf { categories.constraint })
    }

    static func pairingCategory(_ message: XPCReceivedMessage, team: String, signingID: String) -> PeerCategory? {
        guard validClaim(team: team, signingID: signingID) else { return nil }
        return PeerCategory.allCases.first { category in
            guard let rule = try? category.requirement(team: team, signingID: signingID) else { return false }
            return message.senderSatisfies(.codeRequirement(rule))
        }
    }

    static func validClaim(team: String, signingID: String) -> Bool {
        team.range(of: #"^[A-Z0-9]{10}\z"#, options: .regularExpression) != nil &&
        signingID.range(of: #"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z"#, options: .regularExpression) != nil &&
        !isInterpreter(signingID)
    }

    // Bound the transport to the catalog. Only a per-message match of the
    // exact team and identifier pair can select an app and its capabilities.
    static func sessionRequirement(teams: [String], signingIDs: [String],
                                   allowedCategories: AllowedValidationCategories) throws -> XPCPeerRequirement {
        guard !teams.isEmpty, !signingIDs.isEmpty else { throw PeerAuthError.invalidRequirement }
        return .codeRequirement(try ProcessCodeRequirement.allOf {
            TeamIdentifier.in(Array(Set(teams)))
            SigningIdentifier.in(Array(Set(signingIDs)))
            allowedCategories.constraint
        })
    }

    /// The kernel checks the claim even for clients without a team entitlement.
    /// Pairing must still obtain consent before adding a verified signer.
    static func verifyClaimedIdentity(auditToken: audit_token_t, teamIdentifier: String, signingIdentifier: String,
                                      allowedCategories: AllowedValidationCategories = .release)
        -> Result<VerifiedPeerIdentity, PeerAuthError> {
        verifyPeer(auditToken: auditToken, expectedTeam: teamIdentifier, expectedSigningID: signingIdentifier,
                   allowedCategories: allowedCategories)
    }

    static func verifyPeer(auditToken: audit_token_t, expectedTeam: String, expectedSigningID: String,
                           allowedCategories: AllowedValidationCategories = .release, pairedCategory: PeerCategory? = nil)
        -> Result<VerifiedPeerIdentity, PeerAuthError> {
        guard let task = SecTaskCreateWithAuditToken(nil, auditToken) else { return .failure(.unavailable) }
        // Mandatory preflight. Validating an unsigned task can trap inside Security.
        guard let identifier = SecTaskCopySigningIdentifier(task, nil) as String?, !identifier.isEmpty else {
            return .failure(.unsigned)
        }
        guard identifier.utf8.elementsEqual(expectedSigningID.utf8) else { return .failure(.wrongIdentifier) }
        guard let pid = pid_t(exactly: auditToken.val.5), pid > 1, auditToken.val.1 == geteuid(),
              let name = processName(pid), !name.isEmpty else { return .failure(.unavailable) }
        guard !isInterpreter(identifier), !isInterpreter(name) else { return .failure(.interpreter) }
        guard let rule = try? requirement(team: expectedTeam, signingID: expectedSigningID, allowedCategories: allowedCategories)
        else { return .failure(.invalidRequirement) }
        guard (try? SecTaskValidateForRequirement(task: task, requirement: rule)) == true else {
            return .failure(.untrusted)
        }
        if let pairedCategory {
            guard let pinned = try? pairedCategory.requirement(team: expectedTeam, signingID: identifier),
                  (try? SecTaskValidateForRequirement(task: task, requirement: pinned)) == true else {
                return .failure(.untrusted)
            }
        }
        return .success(VerifiedPeerIdentity(teamIdentifier: expectedTeam, signingIdentifier: identifier))
    }

    // No disk or entitlement lookup. The short name is a veto, never evidence of identity.
    private static func processName(_ pid: pid_t) -> String? {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard sysctl(&mib, 4, &info, &size, nil, 0) == 0, size > 0 else { return nil }
        return withUnsafeBytes(of: info.kp_proc.p_comm) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
    }
}
