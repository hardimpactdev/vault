import Foundation
import BitwardenSdk

/// A new server identity with the source's complete encrypted content. Retaining
/// the wrapped item key lets opaque fields and passkeys survive without inventing
/// a crypto format. Attachments are uploaded independently before success.
enum EntryDuplicate {
    static func client(for source: EncryptedCipher, vault: EncryptedVault, unlocked: Client) async throws -> Client {
        try await client(organizationID: source.organizationId, vault: vault, unlocked: unlocked)
    }

    static func client(organizationID: String?, vault: EncryptedVault, unlocked: Client) async throws -> Client {
        guard let organizationID else { return unlocked }
        let response = try vault.response()
        let organizations = (response.profile.organizations ?? []).filter { $0.id == organizationID }
        guard organizations.count == 1, let organization = organizations.first,
              organization.isConfirmed, let key = organization.key else {
            throw VaultError.message("Sync to refresh access to this organization.")
        }
        let isolated = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        isolated.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        try await isolated.platform().loadFlags(flags: ["pm-34500-strict-cipher-decryption": true])
        try await isolated.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
            userId: response.profile.id, kdfParams: vault.kdf.sdkValue(), email: vault.email,
            accountCryptographicState: .v1(privateKey: vault.encryptedPrivateKey),
            method: .decryptedKey(decryptedUserKey: unlocked.crypto().getUserEncryptionKey()), upgradeToken: nil))
        try await isolated.crypto().initializeOrgCrypto(req: InitOrgCryptoRequest(organizationKeys: [organizationID: key]))
        return isolated
    }

    static func validate(_ cipher: EncryptedCipher) throws {
        guard cipher.deletedDate == nil, cipher.archivedDate == nil,
              cipher.edit ?? (cipher.organizationId == nil),
              cipher.viewPassword ?? (cipher.organizationId == nil), cipher.data == nil else {
            throw VaultError.message("Only active entries with permission to edit and view secrets can be duplicated.")
        }
        if cipher.organizationId != nil, (cipher.collectionIds ?? []).isEmpty {
            throw VaultError.message("Sync this shared entry's collections before duplicating it.")
        }
    }

    static func payload(raw: Data, name: String, notes: String?, login: LoginDraft?, client: Client) async throws -> Data {
        let source = try JSONDecoder().decode(EncryptedCipher.self, from: raw)
        try validate(source)
        var object = try JSONSerialization.jsonObject(with: raw) as? [String: Any] ?? [:]
        try EntryProperties.requireFullPayload(object)
        guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              name.utf8.count <= 1_024, (notes?.utf8.count ?? 0) <= 100_000 else {
            throw VaultError.message("Enter a name up to 1,024 bytes and notes up to 100 KB.")
        }
        if let login {
            // Existing editor preserves all fields it does not expose, including
            // passkeys, URI match settings, hidden custom fields and history.
            // A shared login is copied into its own organization and collections,
            // the same destination the shared edit path writes to.
            let changed = try await LoginDraft.payload(raw: raw, draft: login, client: client,
                                                       shared: OrganizationEditing.destination(source))
            object = try JSONSerialization.jsonObject(with: changed) as? [String: Any] ?? [:]
        } else {
            let old = try await client.vault().ciphers().decrypt(cipher: source.sdkValue())
            guard source.key != nil || (name == old.name && notes == old.notes) else {
                throw VaultError.message("This older entry can be copied unchanged. Update it in Bitwarden before editing its copy.")
            }
            let view = CipherView(id: nil, organizationId: old.organizationId, folderId: old.folderId,
                collectionIds: old.collectionIds, key: old.key, name: name, notes: notes,
                type: old.type, login: old.login, identity: old.identity, card: old.card,
                secureNote: old.secureNote, sshKey: old.sshKey, bankAccount: old.bankAccount,
                driversLicense: old.driversLicense, passport: old.passport,
                favorite: old.favorite, reprompt: old.reprompt, organizationUseTotp: old.organizationUseTotp,
                edit: old.edit, permissions: old.permissions, viewPassword: old.viewPassword,
                localData: nil, attachments: nil, attachmentDecryptionFailures: nil,
                fields: nil, passwordHistory: nil, creationDate: .now, deletedDate: nil,
                revisionDate: .now, archivedDate: nil, partial: old.partial)
            let encrypted = try await client.vault().ciphers().encrypt(cipherView: view)
            if source.key != nil {
                // The wrapped key may receive a fresh IV. Verify the actual item
                // key stayed the same before mixing new and preserved ciphertext.
                let checked = try await client.vault().ciphers().decrypt(cipher: encrypted.cipher)
                guard checked.key == old.key, encrypted.cipher.data == nil else {
                    throw VaultError.message("This entry's encryption cannot be copied safely.")
                }
                object["name"] = encrypted.cipher.name
                object["notes"] = encrypted.cipher.notes ?? NSNull() as Any
            }
            object["encryptedFor"] = encrypted.encryptedFor
            object["encryptedByKeyId"] = encrypted.encryptedByKeyId
        }
        // Server identity, dates, access flags and attachment locations are not
        // content. A POST creates fresh identity/dates; blobs get new locations.
        for key in ["id", "object", "creationDate", "revisionDate", "deletedDate", "archivedDate",
                    "lastKnownRevisionDate", "attachments", "attachments2", "edit", "viewPassword",
                    "permissions", "organizationUseTotp", "localData", "partialData"] {
            object.removeValue(forKey: key)
        }
        return try JSONSerialization.data(withJSONObject: object)
    }

    static func verify(saved: Data, payload: Data, sourceID: String) throws -> EncryptedCipher {
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: saved)
        try validate(cipher)
        guard UUID(uuidString: cipher.id) != nil, cipher.id != sourceID else {
            throw VaultError.message("The server did not create a separate entry.")
        }
        let expected = try EntryProperties.comparableContent(payload)
        let actual = try EntryProperties.comparableContent(saved)
        try EncryptedRecordMutation.requirePreserved(expected, in: actual, ignoring: ["encryptedFor", "encryptedByKeyId", "collectionIds"])
        guard Set(cipher.collectionIds ?? []) == Set(expected["collectionIds"] as? [String] ?? []) else {
            throw VaultError.message("The copied entry's collections could not be verified.")
        }
        return cipher
    }
}
