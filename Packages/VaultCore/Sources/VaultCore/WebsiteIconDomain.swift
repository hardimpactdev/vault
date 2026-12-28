import Foundation

public enum WebsiteIconDomain {
    static func isValid(_ host: String) -> Bool {
        guard host.utf8.count <= 253, host.contains(".") else { return false }
        return host.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            !label.isEmpty && label.count <= 63 && label.first != "-" && label.last != "-" &&
                label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
        }
    }

    public static func host(for item: VaultItem) -> String? {
        guard item.isLogin, !item.requiresMasterPassword else { return nil }
        for uri in item.uris {
            guard uri.match != .never, let value = uri.uri, let url = URLComponents(string: value),
                  ["http", "https"].contains(url.scheme?.lowercased() ?? ""),
                  url.user == nil, url.password == nil, let host = url.host?.lowercased(),
                  isValid(host) else { continue }
            return host
        }
        return nil
    }
}
