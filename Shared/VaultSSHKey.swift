import Foundation

// Decrypted SDK output. Memory only; never encode into the encrypted disk cache.
struct VaultSSHKey: Sendable {
    let id: String
    let name: String
}

// Short-lived SDK handoff only. Never retained on VaultSession.
struct VaultSSHKeyMaterial: Sendable {
    let id: String
    let name: String
    let privateKey: String
}

/// Identifies the encrypted version shown in details, without retaining a secret.
struct SSHPrivateKeySource: Hashable {
    let revision: String
    var pendingID: UUID? = nil
    var editVersion: UUID? = nil
    var publicKey: String? = nil
    var fingerprint: String? = nil
}
