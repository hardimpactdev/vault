import Foundation
import BitwardenSdk

/// A patch against one encrypted server record. SDK projections supply plaintext
/// and new ciphertext only. The original dictionaries own everything else.
struct EncryptedRecordMutation {
    typealias Object = [String: Any]
    private let client: Client
    private let source: EncryptedCipher?
    private let old: CipherView?
    private let object: Object
    private let type: CipherType
    private let shared: SharedDestination?
    private let now = Date()

    private init(raw: Data?, type: CipherType, client: Client, shared: SharedDestination? = nil,
                 upgradeLogin: Bool = false) async throws {
        self.client = client
        self.type = type
        self.shared = shared
        guard var raw else {
            source = nil
            old = nil
            object = [:]
            return
        }
        var cipher = try JSONDecoder().decode(EncryptedCipher.self, from: raw)
        guard cipher.type == type.rawValue else { throw VaultError.message("The entry type changed. Reopen the editor.") }
        if cipher.key == nil, shared == nil, upgradeLogin || type == .sshKey {
            raw = try await Self.upgradeLegacy(raw: raw, client: client, type: type)
            cipher = try JSONDecoder().decode(EncryptedCipher.self, from: raw)
        }
        try Self.validate(cipher, organizationID: shared?.organizationID)
        var record = try Self.dictionary(raw)
        try Self.requireFullPayload(record)
        if type == .login {
            guard let login = record["login"] as? Object else { throw VaultError.message("Missing login.") }
            record["login"] = try Self.withoutLegacyWebsiteAlias(login)
        }
        source = cipher
        object = record
        old = try await client.vault().ciphers().decrypt(cipher: cipher.sdkValue())
    }

    private static func dictionary(_ raw: Data) throws -> Object {
        guard let record = try JSONSerialization.jsonObject(with: raw) as? Object else {
            throw VaultError.message("Invalid encrypted entry.")
        }
        return record
    }

    private static var invalid: VaultError {
        .message("The encrypted entry could not be verified. Nothing was sent.")
    }

    /// Build one SDK input even when the editor changes both content and
    /// properties. Row identities always refer to the unmodified source.
    private func compose(name: String, notes: String?, properties: EntryProperties? = nil,
                         login: LoginView? = nil, previous: PasswordHistoryView? = nil,
                         record: RecordDraft? = nil, sshKey: SshKeyView? = nil,
                         creating: Bool = false,
                         patch: (inout Object, Cipher) throws -> Void = { _, _ in }) async throws
        -> (payload: Data, cipher: EncryptedCipher, view: CipherView) {
        let rows = try fieldEdits(properties, database: record?.database)
        let view = CipherView(id: old?.id, organizationId: shared?.organizationID, folderId: old?.folderId,
            collectionIds: shared?.collectionIDs ?? [], key: old?.key, name: name, notes: notes,
            type: type, login: login ?? old?.login, identity: record?.identity ?? old?.identity,
            card: record?.card ?? old?.card, secureNote: type == .secureNote ? SecureNoteView(type: .generic) : nil,
            sshKey: sshKey ?? old?.sshKey, bankAccount: old?.bankAccount, driversLicense: old?.driversLicense,
            passport: old?.passport, favorite: properties?.favorite ?? old?.favorite ?? false,
            reprompt: properties?.reprompt ?? old?.reprompt ?? .none, organizationUseTotp: false, edit: true, permissions: nil,
            viewPassword: true, localData: nil, attachments: nil, attachmentDecryptionFailures: nil,
            fields: rows?.map(\.view), passwordHistory: previous.map { [$0] },
            creationDate: old?.creationDate ?? now, deletedDate: nil, revisionDate: old?.revisionDate ?? now,
            archivedDate: nil, partial: false)
        let context = try await client.vault().ciphers().encrypt(cipherView: view)
        let cipher = context.cipher
        guard cipher.data == nil else { throw Self.invalid }
        var result = object
        if source == nil {
            guard let key = cipher.key else { throw Self.invalid }
            result = ["id": UUID().uuidString, "key": key, "type": type.rawValue, "revisionDate": now.ISO8601Format(),
                      "favorite": false, "reprompt": 0]
            if let shared {
                result["organizationId"] = shared.organizationID
                result["collectionIds"] = shared.collectionIDs
                result["edit"] = true
                result["viewPassword"] = true
            }
        }
        if !ExactUTF8.equal(old?.name, name) { result["name"] = cipher.name }
        if source == nil || !ExactUTF8.equal(old?.notes, notes) { result["notes"] = cipher.notes ?? NSNull() as Any }
        if let properties {
            if let policy = properties.reprompt { result["reprompt"] = policy.rawValue }
            result["favorite"] = properties.favorite
            result["folderId"] = properties.folderID ?? NSNull() as Any
        }
        if let rows {
            let fields = cipher.fields ?? []
            guard fields.count == rows.count else { throw Self.invalid }
            result["fields"] = zip(rows, fields).map { $0.merging($1) }
        }
        try patch(&result, cipher)
        result["lastKnownRevisionDate"] = creating ? nil : source?.revisionDate
        result["encryptedFor"] = context.encryptedFor
        result["encryptedByKeyId"] = context.encryptedByKeyId
        let payload = try JSONSerialization.data(withJSONObject: result)
        let mapped = try JSONDecoder().decode(EncryptedCipher.self, from: payload)
        let checked = try await client.vault().ciphers().decrypt(cipher: mapped.sdkValue())
        guard old == nil || checked.key == old?.key,
              ExactUTF8.equal(checked.name, name), ExactUTF8.equal(checked.notes, notes),
              Self.fieldsEqual(checked.fields ?? [], rows?.map(\.view) ?? old?.fields ?? []) else { throw Self.invalid }
        return (payload, mapped, checked)
    }
}

// MARK: - Login fields

extension EncryptedRecordMutation {
    private typealias WebsiteRow = LoginDraft.WebsiteRow

    private struct Website {
        let source: Int?
        let view: LoginUriView?
        let match: Int?
        let changed: Bool
    }

    // Only the SDK's visible entries have editor indexes. If it filtered out
    // records, resolve their positions individually, even for duplicate URLs.
    private func websitesToSave(_ draft: LoginDraft, visible: [LoginUriView]) async throws -> [Website] {
        let original = source
        let source = original?.login?.uris ?? []
        let invalid = VaultError.message("The websites changed. Reopen the login and try again.")
        var indexes = Array(source.indices)
        if let original, visible.count != source.count {
            indexes = []
            for (index, uri) in source.enumerated() {
                let single = try await client.vault().ciphers().decrypt(cipher: original.sdkValue(loginURIs: [uri]))
                guard let entry = single.login?.uris?.first else { continue }
                guard visible.indices.contains(indexes.count), entry == visible[indexes.count],
                      ExactUTF8.equal(entry.uri, visible[indexes.count].uri) else { throw invalid }
                indexes.append(index)
            }
        }
        guard indexes.count == visible.count else { throw invalid }
        let editable = visible.indices.filter { WebsiteRow.editable(visible[$0]) }
        let requested = draft.websiteRows ?? draft.addresses.enumerated().map { offset, address in
            WebsiteRow(address: address, originalIndex: editable.indices.contains(offset) ? editable[offset] : nil)
        }
        var used = Set<Int>()
        var result: [Website] = []
        for row in requested {
            let address = row.address.trimmingCharacters(in: .whitespacesAndNewlines)
            if let index = row.originalIndex, original != nil {
                guard visible.indices.contains(index), WebsiteRow.editable(visible[index]),
                      used.insert(index).inserted else { throw invalid }
                let raw = indexes[index], mode = source[raw].match
                if ExactUTF8.equal(row.address, visible[index].uri) {
                    result.append(Website(source: raw, view: visible[index], match: mode, changed: false))
                } else {
                    guard !address.isEmpty else { throw VaultError.message("Enter an address or delete the website.") }
                    let view = LoginUriView(uri: address, match: LoginMatch.sdk(mode), uriChecksum: nil)
                    result.append(Website(source: raw, view: view, match: mode, changed: true))
                }
            } else if !address.isEmpty {
                let view = LoginUriView(uri: address, match: LoginMatch.sdk(row.match), uriChecksum: nil)
                result.append(Website(source: nil, view: view, match: row.match, changed: true))
            }
        }
        // A missing editable row means deletion only for an explicit editor
        // list. Interleave untouched records in their original source order.
        let bySource = Dictionary(uniqueKeysWithValues: zip(indexes, visible.indices))
        var edits = result.makeIterator()
        var ordered: [Website] = []
        for index in source.indices {
            if let i = bySource[index], WebsiteRow.editable(visible[i]) {
                if used.contains(i) {
                    guard let next = edits.next() else { throw invalid }
                    ordered.append(next)
                    continue
                }
                if draft.websiteRows != nil { continue }
            }
            ordered.append(Website(source: index, view: bySource[index].map { visible[$0] },
                                   match: source[index].match, changed: false))
        }
        ordered.append(contentsOf: edits)
        return ordered
    }

    private func normalizedSeed(_ input: String) throws -> String {
        let seed = try OTPSecret.normalize(input)
        do { _ = try client.vault().generateTotp(key: seed, time: Date()) }
        catch { throw VaultError.message("Enter a valid authenticator setup key or TOTP setup link.") }
        return seed
    }

    static func prepare(raw: Data?, draft: LoginDraft, client: Client, shared: SharedDestination?) async throws -> LoginDraft.Prepared {
        guard !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw VaultError.message("Enter an item name.")
        }
        let edit = try await Self(raw: raw, type: .login, client: client, shared: shared, upgradeLogin: true)
        let prior = edit.old?.login
        let input = draft.totp.trimmingCharacters(in: .whitespacesAndNewlines)
        let code: String?
        if ExactUTF8.equal(draft.totp, prior?.totp) { code = prior?.totp }
        else { code = try input.isEmpty ? nil : edit.normalizedSeed(input) }
        let websites = try await edit.websitesToSave(draft, visible: prior?.uris ?? [])
        let saved = try await edit.updateLogin(name: draft.name, notes: draft.notes, username: draft.username,
            password: draft.password, seed: code, websites: websites, properties: draft.properties)
        let prepared = LoginDraft.Prepared(payload: saved.payload, totp: code, websites: websites.compactMap(\.view),
                                           matches: websites.map(\.match), fields: saved.view.fields ?? [])
        guard prepared.verifies(saved.cipher, view: saved.view, draft: draft) else { throw invalid }
        return prepared
    }

    static func setCode(raw: Data, seed: String, client: Client) async throws -> Data {
        let edit = try await Self(raw: raw, type: .login, client: client, upgradeLogin: true)
        guard let old = edit.old, let login = old.login, (edit.source?.reprompt ?? 0) == 0 else {
            throw VaultError.message("Code setup supports personal login items without a password reprompt.")
        }
        let code = try edit.normalizedSeed(seed)
        return try await edit.updateLogin(name: old.name, notes: old.notes, username: login.username,
            password: login.password, seed: code).payload
    }

    static func replacePassword(raw: Data, request: PasswordSaveRequest, website: String,
                                explicitSelection: Bool, client: Client) async throws -> Data {
        let edit = try await Self(raw: raw, type: .login, client: client, upgradeLogin: true)
        guard let original = edit.source, let view = edit.old, let login = view.login, (original.reprompt ?? 0) == 0 else {
            throw VaultError.message("Update this item in Vault or Bitwarden instead.")
        }
        guard explicitSelection || (ExactUTF8.equal(view.login?.username ?? "", request.username) &&
              DomainMatcher.matches(VaultItem(id: original.id, name: view.name,
                username: view.login?.username, password: nil, notes: nil,
                uris: view.login?.uris ?? [], requiresMasterPassword: false, isLogin: true), services: [request.service], exactHostOnly: true)) else {
            throw VaultError.message("This login does not match the website and account.")
        }

        let append = explicitSelection && login.uris?.contains { ExactUTF8.equal($0.uri, website) } != true
        return try await edit.updateLogin(name: view.name, notes: view.notes,
            username: explicitSelection ? request.username : login.username,
            password: request.password, seed: login.totp, append: append ? website : nil).payload
    }

    /// A nil website list leaves every source row in place, even those the
    /// SDK cannot display. An explicit append never indexes that projection.
    private func updateLogin(name: String, notes: String?, username: String?, password: String?, seed: String?,
                             websites: [Website]? = nil, append: String? = nil, properties: EntryProperties? = nil) async throws
        -> (payload: Data, cipher: EncryptedCipher, view: CipherView) {
        let prior = old?.login
        let changed = !ExactPassword.equal(prior?.password, password)
        let previous = changed ? prior?.password.flatMap {
            $0.isEmpty ? nil : PasswordHistoryView(password: $0, lastUsedDate: now)
        } : nil
        let addition = append.map { LoginUriView(uri: $0, match: nil, uriChecksum: nil) }
        let uris = websites?.filter(\.changed).compactMap(\.view) ?? addition.map { [$0] } ?? []
        let view = LoginView(username: username, password: password, passwordRevisionDate: changed ? now : nil,
                             uris: uris, totp: seed, autofillOnPageLoad: prior?.autofillOnPageLoad, fido2Credentials: nil)
        let saved = try await compose(name: name, notes: notes, properties: properties, login: view, previous: previous) { result, cipher in
            guard let login = cipher.login, (login.uris?.count ?? 0) == uris.count else { throw Self.invalid }
            var fields = result["login"] as? Object ?? [:]
            if !ExactUTF8.equal(prior?.username, username) { fields["username"] = login.username ?? NSNull() as Any }
            if source == nil || !ExactUTF8.equal(prior?.totp, seed) { fields["totp"] = login.totp ?? NSNull() as Any }
            if changed {
                fields["password"] = login.password ?? NSNull() as Any
                fields["passwordRevisionDate"] = now.ISO8601Format()
                if previous != nil {
                    guard let history = cipher.passwordHistory?.first else { throw Self.invalid }
                    var entries = result["passwordHistory"] as? [Object] ?? []
                    entries.insert(["password": history.password, "lastUsedDate": history.lastUsedDate.ISO8601Format()], at: 0)
                    result["passwordHistory"] = entries
                }
            }
            if websites != nil || append != nil {
                let records = fields["uris"] as? [Object] ?? []
                guard records.count == (source?.login?.uris?.count ?? 0) else { throw Self.invalid }
                var replacements = (login.uris ?? []).makeIterator()
                func replace(_ base: Object, match: Int?) throws -> Object {
                    guard let uri = replacements.next(), let value = uri.uri else { throw Self.invalid }
                    var entry = base
                    entry["uri"] = value
                    entry["uriChecksum"] = uri.uriChecksum ?? NSNull() as Any
                    entry["match"] = match ?? NSNull() as Any
                    return entry
                }
                if let websites {
                    fields["uris"] = try websites.map { row in
                        let base = row.source.map { records[$0] } ?? [:]
                        return try row.changed ? replace(base, match: row.match) : base
                    }
                } else {
                    fields["uris"] = try records + [replace([:], match: nil)]
                }
            }
            result["login"] = fields
        }
        let actual = saved.view.login
        guard ExactUTF8.equal(actual?.username, username), ExactPassword.equal(actual?.password, password),
              ExactUTF8.equal(actual?.totp, seed) else { throw Self.invalid }
        if websites == nil {
            let expected = (prior?.uris ?? []) + (addition.map { [$0] } ?? [])
            guard Self.websitesEqual(actual?.uris ?? [], expected),
                  (saved.cipher.login?.uris ?? []).map(\.match) == (source?.login?.uris ?? []).map(\.match) + (append == nil ? [] : [nil])
            else { throw Self.invalid }
        }
        return saved
    }

    static func websitesEqual(_ lhs: [LoginUriView], _ rhs: [LoginUriView]) -> Bool {
        lhs.elementsEqual(rhs) { ExactUTF8.equal($0.uri, $1.uri) && $0.match == $1.match }
    }
}

// MARK: - Custom fields and Database schema

extension EncryptedRecordMutation {
    private struct FieldEdit {
        let view: FieldView
        let raw: Object
        let original: FieldView?

        func merging(_ encrypted: Field) -> Object {
            var row = raw
            if original == nil || !ExactUTF8.equal(view.name, original?.name) {
                row["name"] = encrypted.name ?? NSNull() as Any
            }
            if original == nil || !ExactUTF8.equal(view.value, original?.value) {
                row["value"] = encrypted.value ?? NSNull() as Any
            }
            if view.type != original?.type { row["type"] = encrypted.type.rawValue }
            if original == nil || view.linkedId != original?.linkedId {
                row["linkedId"] = encrypted.linkedId ?? NSNull() as Any
            }
            return row
        }
    }

    private func fieldEdits(_ properties: EntryProperties?, database: DatabaseConnection?) throws -> [FieldEdit]? {
        guard properties != nil || database != nil else { return nil }
        let original = old?.fields ?? []
        let raw = object["fields"] as? [Object] ?? []
        guard raw.count == original.count else { throw Self.invalid }
        let prior = DatabaseConnection.parse(type: type, fields: original)
        let schema = database != nil || prior != nil
        let protected = Set(original.indices.filter { schema && DatabaseConnection.fieldNames.contains(original[$0].name ?? "") })
        let custom = try properties.map { try customFields($0, original: original, raw: raw, protected: protected, database: schema) }
        var edits = (custom ?? []).makeIterator()
        var remaining = Dictionary(uniqueKeysWithValues: (database?.fields ?? []).map { ($0.name!, $0) })
        var rows: [FieldEdit] = []
        for (index, field) in original.enumerated() {
            if !protected.contains(index), custom != nil {
                if let edit = edits.next() { rows.append(edit) }
                continue
            }
            var value = field
            if database != nil, let name = field.name, protected.contains(index) {
                guard let next = remaining.removeValue(forKey: name) else { continue } // Removed SSH setting.
                // Compare parsed values so an untouched port keeps its raw spelling.
                let parsed = prior?.fields.first { $0.name == name }
                if !ExactUTF8.equal(parsed?.value, next.value) { value = next }
            }
            rows.append(FieldEdit(view: value, raw: raw[index], original: field))
        }
        for field in database?.fields ?? [] where remaining[field.name!] != nil {
            rows.append(FieldEdit(view: field, raw: [:], original: nil))
        }
        rows.append(contentsOf: edits)
        guard rows.count <= 128 else { throw VaultError.message("Use at most 128 custom fields.") }
        if shared != nil, DatabaseConnection.parse(type: type, fields: rows.map(\.view)) != nil {
            throw VaultError.message("Shared Database entries are read-only. Keep this entry as a secure note.")
        }
        return rows
    }

    private func customFields(_ draft: EntryProperties, original: [FieldView], raw: [Object],
                              protected: Set<Int>, database: Bool) throws -> [FieldEdit] {
        if let issue = draft.reservedNameIssue { throw VaultError.message(issue) }
        guard draft.fields.count <= 128, draft.folderID == nil || UUID(uuidString: draft.folderID!) != nil else {
            throw VaultError.message("Invalid entry properties.")
        }
        var used = Set<Int>()
        func unchanged(_ field: CustomFieldDraft) -> Bool {
            guard let index = field.sourceIndex, original.indices.contains(index) else { return false }
            let old = original[index]
            return field.type == old.type && field.linkedID == old.linkedId &&
                ExactUTF8.equal(field.name, old.name ?? "") && ExactUTF8.equal(field.value, old.value ?? "")
        }
        for field in draft.fields {
            guard unchanged(field) || !field.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, field.name.utf8.count <= 1024,
                  field.value.utf8.count <= 8192, !database || !DatabaseConnection.fieldNames.contains(field.name) else {
                throw VaultError.message("Give each field a name up to 1,024 bytes and a value up to 8 KB. Database field names are reserved.")
            }
            if let index = field.sourceIndex {
                guard original.indices.contains(index), !protected.contains(index), used.insert(index).inserted else { throw VaultError.message("The custom fields changed. Reopen the editor.") }
                if original[index].type == .linked || field.type == .linked {
                    guard unchanged(field) else {
                        throw VaultError.message("Linked fields are preserved unchanged. Manage their links in Bitwarden.")
                    }
                }
            } else if field.type == .linked { throw VaultError.message("New linked fields are not supported.") }
            if !unchanged(field), field.type == .boolean, !["true", "false"].contains(field.value) { throw VaultError.message("Choose a checkbox value.") }
        }
        // Invalid markers are opaque until repaired in another client. Do not drop
        // or overwrite them through an unrelated custom-field edit.
        let oldMarkers = original.indices.filter { original[$0].name == VaultTags.fieldName }
        let tagDrafts = draft.fields.filter(\.isTagMarker)
        if (try? VaultTags.read(original)) == nil {
            guard oldMarkers.count == tagDrafts.count,
                  tagDrafts.allSatisfy({ unchanged($0) && oldMarkers.contains($0.sourceIndex ?? -1) }) else { throw VaultTags.invalid }
        } else {
            _ = try VaultTags.read(tagDrafts.map(\.sdkValue))
        }
        return draft.fields.map { field in
            guard let index = field.sourceIndex else { return FieldEdit(view: field.sdkValue, raw: [:], original: nil) }
            return FieldEdit(view: unchanged(field) ? original[index] : field.sdkValue, raw: raw[index], original: original[index])
        }
    }

    static func properties(raw: Data, draft: EntryProperties, client: Client, organizationID: String?, creating: Bool) async throws -> Data {
        let source = try JSONDecoder().decode(EncryptedCipher.self, from: raw)
        guard let type = CipherType(rawValue: source.type) else { throw invalid }
        let shared = organizationID.map { SharedDestination(organizationID: $0, collectionIDs: source.collectionIds ?? []) }
        let edit = try await Self(raw: raw, type: type, client: client, shared: shared)
        guard let old = edit.old else { throw invalid }
        return try await edit.compose(name: old.name, notes: old.notes, properties: draft, creating: creating).payload
    }
}

// MARK: - Notes, cards, identities and SSH keys

extension EncryptedRecordMutation {
    static func record(raw: Data?, draft: RecordDraft, client: Client, shared: SharedDestination?) async throws -> Data {
        guard shared == nil || (draft.kind == .secureNote && draft.database == nil) else { throw VaultError.message(OrganizationEditing.restricted) }
        guard !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              draft.name.utf8.count <= 1_024, draft.notes.utf8.count <= 100_000,
              draft.values.values.allSatisfy({ $0.utf8.count <= 8_192 }) else {
            throw VaultError.message("Enter a name up to 1,024 bytes, notes up to 100 KB, and fields up to 8 KB.")
        }
        let edit = try await Self(raw: raw, type: draft.kind.cipherType, client: client, shared: shared)
        if let old = edit.old {
            let original = DatabaseConnection.parse(type: old.type, fields: old.fields ?? [])
            guard (draft.database != nil) == (original != nil) else {
                throw VaultError.message("The entry type changed. Reopen it in the correct editor.")
            }
        }
        if let database = draft.database {
            guard draft.kind == .secureNote, DatabaseConnection.parse(type: .secureNote, fields: database.fields) == database else {
                throw VaultError.message("Check the database fields: driver, host, port, database, username, password and SSH values.")
            }
        }
        let saved = try await edit.compose(name: draft.name, notes: draft.notes, properties: draft.properties, record: draft) { object, cipher in
            try edit.patchRecord(&object, cipher: cipher, kind: draft.kind)
        }
        let checked = saved.view
        guard checked.card == draft.card, checked.identity == draft.identity,
              draft.database == nil || DatabaseConnection.parse(type: .secureNote, fields: checked.fields ?? []) == draft.database else {
            throw invalid
        }
        return saved.payload
    }

    private func patchRecord(_ object: inout Object, cipher: Cipher, kind: RecordKind) throws {
        // Keep the original item key and all fields not exposed by this editor,
        // including opaque fields inside the card/identity object.
        switch kind {
        case .secureNote:
            if source == nil { object["secureNote"] = ["type": 0] }
        case .card:
            guard let card = cipher.card else { throw VaultError.message("Card encryption failed.") }
            var fields = object["card"] as? [String: Any] ?? [:]
            fields["cardholderName"] = card.cardholderName ?? NSNull() as Any
            fields["number"] = card.number ?? NSNull() as Any
            fields["brand"] = card.brand ?? NSNull() as Any
            fields["expMonth"] = card.expMonth ?? NSNull() as Any
            fields["expYear"] = card.expYear ?? NSNull() as Any
            fields["code"] = card.code ?? NSNull() as Any
            object["card"] = fields
        case .identity:
            guard let identity = cipher.identity else { throw VaultError.message("Identity encryption failed.") }
            var fields = object["identity"] as? [String: Any] ?? [:]
            fields["title"] = identity.title ?? NSNull() as Any
            fields["firstName"] = identity.firstName ?? NSNull() as Any
            fields["middleName"] = identity.middleName ?? NSNull() as Any
            fields["lastName"] = identity.lastName ?? NSNull() as Any
            fields["username"] = identity.username ?? NSNull() as Any
            fields["company"] = identity.company ?? NSNull() as Any
            fields["email"] = identity.email ?? NSNull() as Any
            fields["phone"] = identity.phone ?? NSNull() as Any
            fields["address1"] = identity.address1 ?? NSNull() as Any
            fields["address2"] = identity.address2 ?? NSNull() as Any
            fields["address3"] = identity.address3 ?? NSNull() as Any
            fields["city"] = identity.city ?? NSNull() as Any
            fields["state"] = identity.state ?? NSNull() as Any
            fields["postalCode"] = identity.postalCode ?? NSNull() as Any
            fields["country"] = identity.country ?? NSNull() as Any
            fields["ssn"] = identity.ssn ?? NSNull() as Any
            fields["passportNumber"] = identity.passportNumber ?? NSNull() as Any
            fields["licenseNumber"] = identity.licenseNumber ?? NSNull() as Any
            object["identity"] = fields
        }
    }

    static func ssh(raw: Data?, draft: SSHKeyDraft, client: Client) async throws -> Data {
        guard !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              draft.name.utf8.count <= 1024, draft.notes.utf8.count <= 100_000 else {
            throw VaultError.message("Enter a name up to 1,024 bytes and notes up to 100 KB.")
        }
        let edit = try await Self(raw: raw, type: .sshKey, client: client)
        guard let key = draft.replacement ?? edit.old?.sshKey else { throw VaultError.message("Generate or import a private key first.") }
        let saved = try await edit.compose(name: draft.name, notes: draft.notes, properties: draft.properties, sshKey: key) { object, cipher in
            if edit.source == nil || draft.replacement != nil { try patchSSH(&object, cipher: cipher) }
        }
        guard saved.view.sshKey == key else { throw invalid }
        return saved.payload
    }

    private static func patchSSH(_ object: inout Object, cipher: Cipher) throws {
        guard let ssh = cipher.sshKey else { throw invalid }
        var values = object["sshKey"] as? Object ?? [:]
        values["privateKey"] = ssh.privateKey
        values["publicKey"] = ssh.publicKey
        values["keyFingerprint"] = ssh.fingerprint
        object["sshKey"] = values
    }
}

// MARK: - Strict keyless upgrade

extension EncryptedRecordMutation {
    /// Only this complete, known legacy shape may be re-encrypted under a new SDK item key.
    /// Passkeys, attachments and unknown populated data cannot cross that key change.
    static func canUpgradeLegacy(_ raw: Data) -> Bool {
        guard let object = try? JSONSerialization.jsonObject(with: raw) as? [String: Any],
              let source = try? JSONDecoder().decode(EncryptedCipher.self, from: raw) else { return false }
        return (try? validateLegacyShape(object, source: source)) != nil
    }

    static func upgradeLegacy(raw: Data, client: Client, type: CipherType = .login) async throws -> Data {
        var object = try dictionary(raw)
        let source = try JSONDecoder().decode(EncryptedCipher.self, from: raw)
        try requireFullPayload(object)
        let shape: (Object, [Object], [Object], [Object])?
        if type == .sshKey {
            try validateLegacySource(source, type: .sshKey)
            try validateLegacySSH(object)
            shape = nil
        } else {
            shape = try validateLegacyShape(object, source: source)
        }
        let (originalLogin, uris, fields, history) = shape ?? ([:], [], [], [])
        let view = try await client.vault().ciphers().decrypt(cipher: source.sdkValue(includeHistory: true))
        let unsupported = VaultError.message("This older entry has data Vault cannot safely upgrade yet. Nothing was changed.")
        guard (source.passwordHistory?.compactMap({ $0.sdkValue() }).count ?? 0) == history.count,
              (view.fields?.count ?? 0) == fields.count, (view.login?.uris?.count ?? 0) == uris.count,
              (view.passwordHistory?.count ?? 0) == history.count else { throw unsupported }
        let context = try await client.vault().ciphers().encrypt(cipherView: view)
        let encrypted = context.cipher
        guard let key = encrypted.key, !key.isEmpty, encrypted.data == nil,
              (encrypted.passwordHistory?.count ?? 0) == history.count else { throw unsupported }
        object["key"] = key
        object["name"] = encrypted.name
        object["notes"] = encrypted.notes ?? NSNull() as Any
        if shape != nil {
            var login = try withoutLegacyWebsiteAlias(originalLogin)
            guard let encryptedLogin = encrypted.login else { throw unsupported }
            object["fields"] = (encrypted.fields ?? []).map { field -> [String: Any] in
                ["name": field.name ?? NSNull() as Any, "value": field.value ?? NSNull() as Any,
                 "type": field.type.rawValue, "linkedId": field.linkedId ?? NSNull() as Any]
            }
            object["passwordHistory"] = try (encrypted.passwordHistory ?? []).enumerated().map { index, entry -> Object in
                guard let date = history[index]["lastUsedDate"] else { throw unsupported }
                return ["password": entry.password, "lastUsedDate": date]
            }
            login["username"] = encryptedLogin.username ?? NSNull() as Any
            login["password"] = encryptedLogin.password ?? NSNull() as Any
            login["totp"] = encryptedLogin.totp ?? NSNull() as Any
            guard (encryptedLogin.uris ?? []).count == uris.count else { throw unsupported }
            login["uris"] = (encryptedLogin.uris ?? []).enumerated().map { index, uri -> [String: Any] in
                ["uri": uri.uri ?? NSNull() as Any, "match": uris[index]["match"] ?? NSNull() as Any,
                 "uriChecksum": uri.uriChecksum ?? NSNull() as Any]
            }
            object["login"] = login
        } else {
            try patchSSH(&object, cipher: encrypted)
        }
        object["encryptedFor"] = context.encryptedFor
        object["encryptedByKeyId"] = context.encryptedByKeyId
        let result = try JSONSerialization.data(withJSONObject: object)
        let upgraded = try JSONDecoder().decode(EncryptedCipher.self, from: result)
        let checked = try await client.vault().ciphers().decrypt(cipher: upgraded.sdkValue(includeHistory: true))
        // The SDK adds URI checksums during a key upgrade; compare the
        // website and match rule, while strict SDK decryption checks integrity.
        let beforeURIs = view.login?.uris ?? [], afterURIs = checked.login?.uris ?? []
        guard ExactUTF8.equal(checked.name, view.name), ExactUTF8.equal(checked.notes, view.notes),
              ExactUTF8.equal(checked.login?.username, view.login?.username), ExactPassword.equal(checked.login?.password, view.login?.password),
              ExactUTF8.equal(checked.login?.totp, view.login?.totp),
              checked.sshKey == view.sshKey, websitesEqual(beforeURIs, afterURIs),
              fieldsEqual(checked.fields ?? [], view.fields ?? []), (checked.passwordHistory ?? []).elementsEqual(view.passwordHistory ?? [], by: {
                  $0.lastUsedDate == $1.lastUsedDate && ExactPassword.equal($0.password, $1.password)
              }) else {
            throw VaultError.message("The older entry could not be upgraded without changes. Nothing was sent.")
        }
        return result
    }

    private static func validateLegacySource(_ source: EncryptedCipher, type: CipherType) throws {
        guard source.type == type.rawValue, source.organizationId == nil, (source.collectionIds ?? []).isEmpty,
              source.deletedDate == nil, source.archivedDate == nil, source.edit != false,
              source.viewPassword != false, source.data == nil, source.key == nil else {
            throw VaultError.message("Only active personal entries with permission to edit and view secrets can be edited.")
        }
    }

    private static func validateLegacySSH(_ object: [String: Any]) throws {
        let metadata: Set<String> = ["id", "object", "type", "key", "name", "notes", "sshKey", "folderId",
            "organizationId", "collectionIds", "favorite", "reprompt", "revisionDate", "creationDate",
            "deletedDate", "archivedDate", "edit", "viewPassword", "permissions", "organizationUseTotp",
            "encryptedFor", "encryptedByKeyId", "lastKnownRevisionDate"]
        for (field, value) in object where !metadata.contains(field) {
            if value is NSNull { continue }
            if let array = value as? [Any], array.isEmpty { continue }
            throw VaultError.message("This older SSH entry contains additional fields that Vault cannot migrate yet. Update it in Bitwarden first.")
        }
        let ssh = object["sshKey"] as? [String: Any] ?? [:]
        guard Set(ssh.keys).isSubset(of: ["privateKey", "publicKey", "keyFingerprint"]) else {
            throw VaultError.message("This older SSH entry uses fields Vault cannot migrate yet.")
        }
    }

    private static func validateLegacyShape(_ object: [String: Any], source: EncryptedCipher)
        throws -> ([String: Any], [[String: Any]], [[String: Any]], [[String: Any]]) {
        try validateLegacySource(source, type: .login)
        try requireFullPayload(object)
        let unsupported = VaultError.message("This older login has data Vault cannot safely upgrade yet. Edit it in the Bitwarden web vault, then sync Vault. Nothing was changed.")
        // Only mapped ciphertext may cross a key change. Unknown populated
        // structures (including passkeys and attachment keys) must not be copied.
        let known: Set<String> = ["id", "object", "type", "key", "name", "notes", "login", "fields", "passwordHistory",
            "folderId", "organizationId", "collectionIds", "favorite", "reprompt", "revisionDate", "creationDate",
            "deletedDate", "archivedDate", "edit", "viewPassword", "permissions", "organizationUseTotp",
            "encryptedFor", "encryptedByKeyId", "lastKnownRevisionDate"]
        for (key, value) in object where !known.contains(key) {
            guard value is NSNull || (value as? [Any])?.isEmpty == true else { throw unsupported }
        }
        guard let login = object["login"] as? [String: Any] else { throw unsupported }
        let loginKeys: Set<String> = ["username", "password", "totp", "uris", "uri", "passwordRevisionDate", "autofillOnPageLoad", "fido2Credentials"]
        guard Set(login.keys).isSubset(of: loginKeys),
              login["fido2Credentials"] == nil || login["fido2Credentials"] is NSNull ||
                (login["fido2Credentials"] as? [Any])?.isEmpty == true else { throw unsupported }
        func records(_ value: Any?, keys: Set<String>) throws -> [[String: Any]] {
            if value == nil || value is NSNull { return [] }
            guard let rows = value as? [[String: Any]], rows.allSatisfy({ Set($0.keys).isSubset(of: keys) }) else { throw unsupported }
            return rows
        }
        let uris = try records(login["uris"], keys: ["uri", "match", "uriChecksum"])
        _ = try withoutLegacyWebsiteAlias(login)
        for uri in uris {
            if let match = uri["match"], !(match is NSNull) {
                guard match is Int else { throw unsupported }
            }
        }
        let fields = try records(object["fields"], keys: ["name", "value", "type", "linkedId"])
        let history = try records(object["passwordHistory"], keys: ["password", "lastUsedDate"])
        return (login, uris, fields, history)
    }
}

// MARK: - Transport and verification

extension EncryptedRecordMutation {
    /// Vaultwarden echoes the first encrypted website for older clients. Only
    /// normalize a redundant alias; a conflicting value must never be discarded.
    static func withoutLegacyWebsiteAlias(_ original: [String: Any]) throws -> [String: Any] {
        var login = original
        if let alias = login["uri"], !(alias is NSNull) {
            let uris = login["uris"] as? [[String: Any]] ?? []
            guard let address = alias as? String, ExactUTF8.equal(address, uris.first?["uri"] as? String) else {
                throw VaultError.message("This login has conflicting website formats.")
            }
        }
        login.removeValue(forKey: "uri")
        return login
    }

    // FieldView's synthesized equality treats canonically equivalent strings
    // as identical, including hidden secrets. Keep order, type and links too.
    static func fieldsEqual(_ lhs: [FieldView], _ rhs: [FieldView]) -> Bool {
        lhs.elementsEqual(rhs) {
            $0.type == $1.type && $0.linkedId == $1.linkedId &&
                ExactUTF8.equal($0.name, $1.name) && ExactUTF8.equal($0.value, $1.value)
        }
    }

    // EncryptedCipher.sdkValue() does not model the restricted payload.
    static func requireFullPayload(_ object: [String: Any]) throws {
        guard object["partialData"] == nil || object["partialData"] is NSNull else {
            throw VaultError.message("This restricted entry cannot be edited.")
        }
    }

    static func validate(_ cipher: EncryptedCipher, organizationID: String? = nil) throws {
        guard cipher.organizationId == organizationID, organizationID != nil || (cipher.collectionIds ?? []).isEmpty,
              organizationID == nil || (cipher.edit == true && cipher.viewPassword == true),
              cipher.deletedDate == nil, cipher.archivedDate == nil, cipher.edit != false,
              cipher.viewPassword != false, cipher.key != nil, cipher.data == nil else {
            throw VaultError.message("Editing requires an active entry, an item key, and permission to view and edit. Update older entries in Bitwarden first, then sync.")
        }
    }

    static func verify(saved: Data, payload: Data, organizationID: String? = nil,
                       allowingSupportedLegacy: Bool = false) throws -> EncryptedCipher {
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: saved)
        if allowingSupportedLegacy && cipher.key == nil {
            guard organizationID == nil, canUpgradeLegacy(payload),
                  canUpgradeLegacy(saved) else {
                throw VaultError.message("This older login changed or cannot safely be upgraded.")
            }
        } else {
            try validate(cipher, organizationID: organizationID)
        }
        let expected = try comparableContent(payload)
        let actual = try comparableContent(saved)
        try requireFullPayload(actual)
        var ignored: Set<String> = ["id", "object", "revisionDate", "creationDate", "lastKnownRevisionDate", "encryptedFor", "encryptedByKeyId", "edit", "viewPassword", "permissions", "organizationUseTotp"]
        if organizationID != nil {
            guard Set(cipher.collectionIds ?? []) == Set(expected["collectionIds"] as? [String] ?? []) else {
                throw VaultError.message("The server changed the shared entry's collections. Sync and check it before retrying.")
            }
            ignored.insert("collectionIds")
        }
        try requirePreserved(expected, in: actual, ignoring: ignored)
        return cipher
    }

    static func requirePreserved(_ expected: Object, in actual: Object, ignoring ignored: Set<String>) throws {
        for (key, value) in expected where !ignored.contains(key) {
            if value is NSNull, actual[key] == nil || actual[key] is NSNull { continue }
            if let array = value as? [Any], array.isEmpty, actual[key] == nil || actual[key] is NSNull { continue }
            guard let found = actual[key], equalJSON(value, found) else { throw VaultError.message("The server did not preserve the complete entry. Sync and check it before retrying.") }
        }
    }

    // Foundation string equality folds some distinct Unicode sequences. Keep
    // exact bytes for opaque values too, including nested fields and URIs.
    static func equalJSON(_ lhs: Any, _ rhs: Any) -> Bool {
        switch (lhs, rhs) {
        case let (a as String, b as String): return ExactUTF8.equal(a, b)
        case let (a as Object, b as Object):
            return a.count == b.count && a.allSatisfy { key, value in
                guard let index = b.index(forKey: key), ExactUTF8.equal(key, b[index].key) else { return false }
                return equalJSON(value, b[index].value)
            }
        case let (a as [Any], b as [Any]): return a.elementsEqual(b, by: equalJSON)
        case let (a as NSNumber, b as NSNumber): return CFGetTypeID(a) == CFGetTypeID(b) && a == b
        default: return lhs is NSNull && rhs is NSNull
        }
    }

    /// Keep unknown client fields at every depth. Normalize only the server's
    /// compatibility alias, rotating attachment URLs and date formatting.
    static func comparableContent(_ data: Data) throws -> [String: Any] {
        var object = try dictionary(data)
        func normalizeDate(_ key: String, in record: inout [String: Any]) {
            guard let text = record[key] as? String else { return }
            // Keep the comparison JSON-serializable for durable folder receipts.
            // Separate malformed strings from normalized instants.
            if let date = (try? Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse(text))
                ?? (try? Date.ISO8601FormatStyle().parse(text)) {
                record[key] = "instant:\(date.timeIntervalSinceReferenceDate.bitPattern)"
            } else {
                record[key] = "raw:\(text)"
            }
        }
        if let source = object["login"] as? [String: Any] {
            var login = try withoutLegacyWebsiteAlias(source)
            normalizeDate("passwordRevisionDate", in: &login)
            object["login"] = login
        }
        if var history = object["passwordHistory"] as? [[String: Any]] {
            for index in history.indices { normalizeDate("lastUsedDate", in: &history[index]) }
            object["passwordHistory"] = history
        }
        if var attachments = object["attachments"] as? [[String: Any]] {
            for index in attachments.indices { attachments[index].removeValue(forKey: "url") }
            object["attachments"] = attachments
        }
        return object
    }

    static func verified(saved: Data, payload: Data, client: Client) async throws -> (cipher: EncryptedCipher, view: CipherView) {
        let cipher = try verify(saved: saved, payload: payload)
        guard UUID(uuidString: cipher.id) != nil else { throw VaultError.message("Unexpected saved entry.") }
        return (cipher, try await client.vault().ciphers().decrypt(cipher: cipher.sdkValue()))
    }
}
