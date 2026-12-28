import Foundation
import BitwardenSdk

/// A standard encrypted Bitwarden custom field. Never stored in a plaintext index.
public enum VaultTags {
    public static let fieldName = "vault.tags.v1"
    public static func key(_ tag: String) -> String {
        tag.precomposedStringWithCanonicalMapping.folding(options: [.caseInsensitive], locale: Locale(identifier: "en_US_POSIX"))
    }
    static func normalize(_ values: [String]) throws -> [String] {
        guard values.count <= 32 else { throw VaultError.message("Use at most 32 tags per entry.") }
        var seen = Set<String>()
        return try values.compactMap { value in
            let tag = value.trimmingCharacters(in: .whitespacesAndNewlines).precomposedStringWithCanonicalMapping
            guard !tag.isEmpty, tag.utf8.count <= 128, !tag.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else {
                throw VaultError.message("Use tag names from 1 to 128 bytes without control characters.")
            }
            return seen.insert(key(tag)).inserted ? tag : nil
        }
    }
    public static func read(_ fields: [FieldView]) throws -> [String] {
        let markers = fields.filter { $0.name == fieldName }
        guard !markers.isEmpty else { return [] }
        guard markers.count == 1, let marker = markers.first, marker.type == .hidden,
              marker.linkedId == nil, let value = marker.value, value.utf8.count <= 8192,
              let tags = try? JSONDecoder().decode([String].self, from: Data(value.utf8)) else { throw invalid }
        do { return try normalize(tags) } catch { throw invalid }
    }
    static var invalid: VaultError { .message("These tags use an invalid or unsupported format. The original custom field is preserved. Repair it in Bitwarden before editing tags.") }
    public static func encoded(_ tags: [String]) throws -> String {
        String(decoding: try JSONEncoder().encode(normalize(tags)), as: UTF8.self)
    }
}

extension VaultItem {
    public var tags: [String] { canViewSecrets ? (try? VaultTags.read(fields)) ?? [] : [] }
    public var fieldsWithoutTags: [FieldView] { fields.filter { $0.name != VaultTags.fieldName } }
}

extension EntryProperties {
    private var tagMarkers: [FieldView] { fields.filter(\.isTagMarker).map(\.sdkValue) }
    public var tags: [String] { (try? VaultTags.read(tagMarkers)) ?? [] }
    public var tagIssue: String? {
        do { _ = try VaultTags.read(tagMarkers); return nil }
        catch { return VaultTags.invalid.localizedDescription }
    }
    public mutating func setTags(_ values: [String]) throws {
        _ = try VaultTags.read(tagMarkers)
        let tags = try VaultTags.normalize(values)
        if let index = fields.firstIndex(where: \.isTagMarker) {
            if tags.isEmpty { fields.remove(at: index) }
            else { fields[index].value = try VaultTags.encoded(tags) }
        } else if !tags.isEmpty {
            fields.append(CustomFieldDraft(name: VaultTags.fieldName, value: try VaultTags.encoded(tags), type: .hidden, isTagMarker: true))
        }
    }
}

public struct VaultTagFilter: Equatable, Sendable {
    public enum Match: String, CaseIterable, Identifiable, Sendable { case any = "Match any", all = "Match all"; public var id: Self { self } }
    public var selected: Set<String> = []
    public var match: Match = .any

    public init(selected: Set<String> = [], match: Match = .any) {
        self.selected = selected; self.match = match
    }
    public func includes(_ item: VaultItem, canReveal: Bool) -> Bool {
        guard !selected.isEmpty else { return true }
        guard canReveal, item.canViewSecrets else { return false }
        let tags = Set(item.tags.map(VaultTags.key))
        let wanted = Set(selected.map(VaultTags.key))
        return match == .any ? !tags.isDisjoint(with: wanted) : wanted.isSubset(of: tags)
    }
}
