import BitwardenSdk
import Foundation

/// Payment cards a browser may fill. A card has no website, so any HTTPS page may list the
/// eligible cards; the user always picks one, and Vault never submits the payment form.
enum CardFill {
    static func eligible(_ items: [VaultItem]) -> [VaultItem] {
        items.filter {
            $0.type == .card && $0.deletedAt == nil && $0.canViewSecrets && !$0.requiresMasterPassword &&
                !digits($0.card?.number).isEmpty
        }.sorted {
            let comparison = $0.name.localizedCaseInsensitiveCompare($1.name)
            return comparison == .orderedSame ? $0.id < $1.id : comparison == .orderedAscending
        }
    }

    /// Brand, last four digits and expiry. The full number leaves the app only after the user picks the card.
    static func summary(_ card: CardView?) -> String {
        let number = digits(card?.number)
        let month = digits(card?.expMonth), year = digits(card?.expYear)
        return [card?.brand?.trimmingCharacters(in: .whitespaces),
                number.isEmpty ? nil : "•••• " + String(number.suffix(4)),
                month.isEmpty || year.isEmpty ? nil : String(("0" + month).suffix(2)) + "/" + String(year.suffix(2))]
            .compactMap { $0?.isEmpty == false ? $0 : nil }.joined(separator: " · ")
    }

    static func digits(_ value: String?) -> String { (value ?? "").filter(\.isASCII).filter(\.isNumber) }
}

extension LoginMatchGroups {
    /// Cards match no website: every eligible card is offered, none as related.
    init(cards items: [VaultItem]) {
        exact = CardFill.eligible(items); related = []
    }
}
