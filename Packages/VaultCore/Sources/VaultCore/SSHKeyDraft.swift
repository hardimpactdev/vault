import Foundation
import BitwardenSdk

/// Plaintext draft lives only in memory. SDK methods perform all key operations.
public struct SSHKeyDraft: Sendable {
    public var name = ""
    public var notes = ""
    public var replacement: SshKeyView?
    public var properties: EntryProperties? = nil

    public init(name: String = "", notes: String = "", replacement: SshKeyView? = nil,
                properties: EntryProperties? = nil) {
        self.name = name; self.notes = notes; self.replacement = replacement; self.properties = properties
    }

    static func imported(_ text: String, password: String?, client: Client) throws -> SshKeyView {
        guard !text.isEmpty, text.utf8.count <= 64 * 1024 else {
            throw VaultError.message("Choose a private key file smaller than 64 KB, or paste its contents.")
        }
        do { return try client.ssh().importSshKey(importedKey: text, password: password?.isEmpty == false ? password : nil) }
        catch BitwardenError.SshImport(let error) {
            switch error {
            case .PasswordRequired: throw VaultError.message("Enter this private key's passphrase.")
            case .WrongPassword: throw VaultError.message("That passphrase could not unlock the private key.")
            case .UnsupportedKeyType: throw VaultError.message("This key type is not supported by the Bitwarden SDK.")
            default: throw VaultError.message("This is not a supported private key. Select the private key, not its .pub file.")
            }
        } catch { throw VaultError.message("Could not import this private key.") }
    }

    static func payload(raw: Data?, draft: Self, client: Client) async throws -> Data {
        try await EncryptedRecordMutation.ssh(raw: raw, draft: draft, client: client)
    }

    static func verify(saved: Data, payload: Data, client: Client) async throws -> EncryptedCipher {
        let (cipher, view) = try await EncryptedRecordMutation.verified(saved: saved, payload: payload, client: client)
        guard cipher.type == 5, view.sshKey != nil else { throw VaultError.message("Saved SSH key verification failed.") }
        return cipher
    }
}
