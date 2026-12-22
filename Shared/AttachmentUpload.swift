import Foundation
import BitwardenSdk

/// Only encrypted bytes leave this preparation step. No plaintext temporary files.
enum AttachmentUpload {
    static let plaintextLimit = 10 * 1_024 * 1_024
    // SDK attachment framing/padding needs a little room above the plaintext limit.
    static let encryptedLimit = plaintextLimit + 1_024

    static func validate(_ cipher: EncryptedCipher, itemID: String) throws {
        guard cipher.id == itemID, cipher.organizationId == nil, cipher.deletedDate == nil,
              cipher.archivedDate == nil, cipher.edit != false, cipher.viewPassword != false,
              cipher.data == nil else {
            throw VaultError.message("Attachments can only be changed on editable personal entries.")
        }
    }

    static func encrypt(file: URL, cipher: Cipher, client: Client) throws -> AttachmentEncryptResult {
        let scoped = file.startAccessingSecurityScopedResource()
        defer { if scoped { file.stopAccessingSecurityScopedResource() } }
        let values = try file.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        guard values.isRegularFile == true else { throw VaultError.message("Choose a file, not a folder.") }
        guard (values.fileSize ?? 0) <= plaintextLimit else {
            throw VaultError.message("Choose a file up to 10 MB.")
        }
        let handle = try FileHandle(forReadingFrom: file)
        defer { try? handle.close() }
        var bytes = try handle.read(upToCount: plaintextLimit + 1) ?? Data()
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        try Task.checkCancellation()
        return try encrypt(bytes: bytes, name: file.lastPathComponent, cipher: cipher, client: client)
    }

    static func encrypt(bytes: Data, name: String, cipher: Cipher, client: Client) throws -> AttachmentEncryptResult {
        guard bytes.count <= plaintextLimit else { throw VaultError.message("Choose a file up to 10 MB.") }
        guard !name.isEmpty, name.utf8.count <= 1_024 else { throw VaultError.message("This filename is too long.") }
        let result = try client.vault().attachments().encryptBuffer(cipher: cipher,
            attachment: AttachmentView(id: nil, url: nil, size: nil, sizeName: nil, fileName: name, key: nil), buffer: bytes)
        guard result.attachment.key != nil, result.attachment.fileName != nil,
              result.contents.count <= encryptedLimit else { throw VaultError.message("Could not encrypt this attachment.") }
        return result
    }

    static func verify(_ cipher: EncryptedCipher, itemID: String, attachmentID: String,
                       encrypted: AttachmentEncryptResult) throws {
        try validate(cipher, itemID: itemID)
        guard let saved = cipher.attachments?.first(where: { $0.id == attachmentID }),
              saved.key == encrypted.attachment.key, saved.fileName == encrypted.attachment.fileName,
              Int(saved.size ?? "") == encrypted.contents.count else {
            throw VaultError.message("The attachment response could not be verified. Sync and check the entry.")
        }
    }
}
