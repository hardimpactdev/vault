import Foundation

/// Mozilla's public suffix list, including private hosting boundaries. This is
/// URL matching only; vault cryptography remains entirely in Bitwarden's SDK.
enum PublicSuffix {
    private struct Rules {
        var exact = Set<String>()
        var wildcard = Set<String>()
        var exceptions = Set<String>()
    }
    private static let rules: Rules = {
        var result = Rules()
        guard let url = Bundle.main.url(forResource: "public_suffix_list", withExtension: "dat") ?? checkedInList,
              let text = try? String(contentsOf: url, encoding: .utf8) else { return result }
        for line in text.split(separator: "\n") {
            guard !line.hasPrefix("//"), !line.isEmpty else { continue }
            let raw = String(line).trimmingCharacters(in: .whitespacesAndNewlines)
            let prefix = raw.hasPrefix("!") ? "!" : raw.hasPrefix("*.") ? "*." : ""
            let value = String(raw.dropFirst(prefix.count))
            // URL applies the same IDNA conversion as requested website hosts.
            let canonical = value.utf8.allSatisfy { $0 < 128 } ? value.lowercased()
                : (URL(string: "https://" + value)?.host?.lowercased() ?? value.lowercased())
            if prefix == "!" { result.exceptions.insert(canonical) }
            else if prefix == "*." { result.wildcard.insert(canonical) }
            else { result.exact.insert(canonical) }
        }
        return result
    }()

    /// `swift test` has no app bundle, so Debug builds can fall back to the file each app copies in.
    private static var checkedInList: URL? {
        #if DEBUG
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { root.deleteLastPathComponent() }
        return root.appendingPathComponent("Shared/Resources/public_suffix_list.dat")
        #else
        nil
        #endif
    }

    static func baseDomain(_ host: String) -> String? {
        let host = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !rules.exact.isEmpty, !host.contains(":"),
              !host.allSatisfy({ $0.isNumber || $0 == "." }) else { return nil }
        let labels = host.split(separator: ".").map(String.init)
        guard labels.count > 1 else { return nil }
        var suffixCount = 1
        for index in labels.indices {
            let suffix = labels[index...].joined(separator: ".")
            if rules.exceptions.contains(suffix) {
                suffixCount = labels.count - index - 1
                break
            }
            if rules.exact.contains(suffix) { suffixCount = max(suffixCount, labels.count - index) }
            if index > 0 && rules.wildcard.contains(suffix) {
                suffixCount = max(suffixCount, labels.count - index + 1)
            }
        }
        guard labels.count > suffixCount else { return nil }
        return labels.suffix(suffixCount + 1).joined(separator: ".")
    }
}
