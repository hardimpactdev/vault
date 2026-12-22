import Foundation

struct StudioSurface: Codable, Identifiable, Hashable {
    struct State: Codable, Identifiable, Hashable {
        let id: String
        let title: String
    }
    let id: String
    let title: String
    let group: String
    let platforms: [String]
    let trigger: String
    let actions: [String]
    let sources: [String]
    let components: [String]
    let states: [State]
    let width: Double
    let height: Double
    let flow: [String]

    func matches(_ query: String) -> Bool {
        query.isEmpty || ([title, group, trigger] + sources + components + states.map(\.title))
            .joined(separator: " ").localizedStandardContains(query)
    }
}

enum StudioCatalog {
    static let surfaces: [StudioSurface] = {
        guard let url = Bundle.main.url(forResource: "catalog", withExtension: "json"),
              let data = try? Data(contentsOf: url),
              let entries = try? JSONDecoder().decode([StudioSurface].self, from: data), !entries.isEmpty else {
            fatalError("Vault Studio catalog is missing or invalid. Regenerate the project with xcodegen.")
        }
        return entries
    }()
    static let groups = ["Account", "Vault", "Editors", "Organization", "Recovery", "Access", "Browser", "AutoFill", "Extension"]
    static var components: [String] { Array(Set(surfaces.flatMap(\.components))).sorted() }
    static var stateCount: Int { surfaces.reduce(0) { $0 + $1.states.count } }
}
