import Foundation

/// What the sign-in screens show for two-step login. Vault supports authenticator-app codes
/// (provider 0) only; it always submits provider 0.
extension VaultSession {
    public static let unsupportedTwoFactorMessage = "This account's two-step login uses a method Vault does not support yet. Add an authenticator app to the account in the Vaultwarden web vault, then sign in again."
    /// Show the code field only when the server offers an authenticator app.
    public var offersAuthenticatorCode: Bool { twoFactorProviders.contains(0) }
    /// The server asks for two-step login, but only with methods Vault cannot use.
    public var needsUnsupportedTwoFactor: Bool { !twoFactorProviders.isEmpty && !twoFactorProviders.contains(0) }
}
