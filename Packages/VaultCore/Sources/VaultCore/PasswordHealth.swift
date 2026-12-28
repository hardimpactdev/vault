import Foundation
import BitwardenSdk

/// Reports retain identifiers and scores only. Passwords never leave this process.
public enum PasswordHealth {
    struct Input: Sendable {
        let id: String, password: String, username: String, name: String
        let host: String?
        init?(_ item: VaultItem) {
            guard item.isLogin, item.canViewSecrets, !item.requiresMasterPassword,
                  let password = item.password, !password.isEmpty else { return nil }
            id = item.id; self.password = password; username = item.username ?? ""; name = item.name
            host = WebsiteIconDomain.host(for: item)
        }
    }
    public struct Finding: Identifiable, Equatable, Sendable {
        public let id: String
        let strength: UInt8
        let reuseCount: Int
        public var weak: Bool { strength <= 2 }
        public var reused: Bool { reuseCount > 1 }
        var needsAttention: Bool { weak || reused }
        public var summary: String {
            [weak ? "Weak password" : nil, reused ? "Used in \(reuseCount) entries" : nil].compactMap { $0 }.joined(separator: " · ")
        }
    }
    public struct Report: Sendable {
        public let findings: [Finding]
        public let checked: Int
        public let excluded: Int
        var weakCount: Int { findings.filter(\.weak).count }
        var reusedCount: Int { findings.filter(\.reused).count }
    }
    static func analyze(_ inputs: [Input], excluded: Int) throws -> Report {
        // This SDK method is local zxcvbn scoring. No account keys or network
        // client credentials are needed; breach checks are deliberately absent.
        let sdk = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        var counts: [Data: Int] = [:]
        for input in inputs {
            try Task.checkCancellation()
            // Password equality is byte-exact, including Unicode and whitespace.
            // Swift String equality would equate canonically equivalent Unicode.
            counts[Data(input.password.utf8), default: 0] += 1
        }
        var findings: [Finding] = []
        for input in inputs {
            try Task.checkCancellation()
            let score = sdk.auth().passwordStrength(password: input.password,
                email: input.username.contains("@") ? input.username : "",
                additionalInputs: [input.name, input.username, input.host ?? ""].filter { !$0.isEmpty })
            let finding = Finding(id: input.id, strength: score, reuseCount: counts[Data(input.password.utf8)] ?? 1)
            if finding.needsAttention { findings.append(finding) }
        }
        try Task.checkCancellation()
        return Report(findings: findings, checked: inputs.count, excluded: excluded)
    }
}
