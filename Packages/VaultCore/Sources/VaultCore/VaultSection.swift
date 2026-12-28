import Foundation

public enum VaultSection: String, CaseIterable, Identifiable, Sendable {
    case trash = "Trash"
    case health = "Password health"
    case all = "All items"
    case favorites = "Favorites"
    case passwords = "Passwords"
    case codes = "Verification codes"
    case notes = "Secure notes"
    case databases = "Databases"
    case sshKeys = "SSH keys"
    case cards = "Cards"
    case identities = "Identities"
    public var id: String { rawValue }
    public var symbol: String {
        switch self {
        case .trash: "trash"
        case .health: "heart.text.clipboard"
        case .all: "square.grid.2x2"
        case .favorites: "star"
        case .passwords: "key"
        case .codes: "number.square"
        case .notes: "note.text"
        case .databases: "externaldrive"
        case .sshKeys: "terminal"
        case .cards: "creditcard"
        case .identities: "person.text.rectangle"
        }
    }
    public func includes(_ item: VaultItem) -> Bool {
        switch self {
        case .health, .trash: false
        case .all: true
        case .favorites: item.favorite
        case .passwords: item.isLogin
        case .codes: item.isLogin && !item.requiresMasterPassword && !(item.totp ?? "").isEmpty
        case .notes: item.type == .secureNote && item.database == nil
        case .databases: item.database != nil
        case .sshKeys: item.type == .sshKey
        case .cards: item.type == .card
        case .identities: item.type == .identity
        }
    }
}

