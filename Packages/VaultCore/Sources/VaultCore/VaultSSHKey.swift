import Foundation

// Decrypted SDK output. Memory only; never encode into the encrypted disk cache.
public struct VaultSSHKey: Sendable {
    public let id: String
    public let name: String

    public init(id: String, name: String) {
        self.id = id; self.name = name
    }
}

// Short-lived SDK handoff only. Never retained on VaultSession.
public struct VaultSSHKeyMaterial: Sendable {
    public let id: String
    public let name: String
    public let privateKey: String

    public init(id: String, name: String, privateKey: String) {
        self.id = id; self.name = name; self.privateKey = privateKey
    }
}

/// Identifies the encrypted version shown in details, without retaining a secret.
public struct SSHPrivateKeySource: Hashable, Sendable {
    let revision: String
    var pendingID: UUID? = nil
    var editVersion: UUID? = nil
    var publicKey: String? = nil
    var fingerprint: String? = nil
}
