// State bridge adapted from Bitwarden SDK integration tests (GPL-3.0).
// All SDK state remains in memory and is discarded when the client is released.
import BitwardenSdk

actor InMemoryStateBridge: StateBridgeForeignImpl {
    private var userKey: SymmetricCryptoKey?
    private var userKeyId: KeyId?
    private var persistentPinEnvelope: PasswordProtectedKeyEnvelope?
    private var ephemeralPinEnvelope: PasswordProtectedKeyEnvelope?
    private var encryptedPin: EncString?
    private var v2UpgradeToken: V2UpgradeToken?
    private var accountCryptographicState: WrappedAccountCryptographicState?
    private var masterpasswordUnlockData: MasterPasswordUnlockData?
    private var webauthnPrfUnlockData: WebAuthnPrfUnlockData?
    private var kdfConfig: Kdf?
    private var v2EncryptedMigrationsGracePeriodStart: V2EncryptedMigrationsGracePeriodStart?

    func setUserKey(value: SymmetricCryptoKey) { userKey = value }
    func getUserKey() -> SymmetricCryptoKey? { userKey }
    func clearUserKey() { userKey = nil }

    func setUserKeyId(value: KeyId) { userKeyId = value }
    func getUserKeyId() -> KeyId? { userKeyId }
    func clearUserKeyId() { userKeyId = nil }

    func setPersistentPinEnvelope(value: PasswordProtectedKeyEnvelope) { persistentPinEnvelope = value }
    func getPersistentPinEnvelope() -> PasswordProtectedKeyEnvelope? { persistentPinEnvelope }
    func clearPersistentPinEnvelope() { persistentPinEnvelope = nil }

    func setEphemeralPinEnvelope(value: PasswordProtectedKeyEnvelope) { ephemeralPinEnvelope = value }
    func getEphemeralPinEnvelope() -> PasswordProtectedKeyEnvelope? { ephemeralPinEnvelope }
    func clearEphemeralPinEnvelope() { ephemeralPinEnvelope = nil }

    func setEncryptedPin(value: EncString) { encryptedPin = value }
    func getEncryptedPin() -> EncString? { encryptedPin }
    func clearEncryptedPin() { encryptedPin = nil }

    func setV2UpgradeToken(value: V2UpgradeToken) { v2UpgradeToken = value }
    func getV2UpgradeToken() -> V2UpgradeToken? { v2UpgradeToken }
    func clearV2UpgradeToken() { v2UpgradeToken = nil }

    func setAccountCryptographicState(value: WrappedAccountCryptographicState) { accountCryptographicState = value }
    func getAccountCryptographicState() -> WrappedAccountCryptographicState? { accountCryptographicState }
    func clearAccountCryptographicState() { accountCryptographicState = nil }

    func setMasterpasswordUnlockData(value: MasterPasswordUnlockData) { masterpasswordUnlockData = value }
    func getMasterpasswordUnlockData() -> MasterPasswordUnlockData? { masterpasswordUnlockData }
    func clearMasterpasswordUnlockData() { masterpasswordUnlockData = nil }

    func setWebauthnPrfUnlockData(value: WebAuthnPrfUnlockData) { webauthnPrfUnlockData = value }
    func getWebauthnPrfUnlockData() -> WebAuthnPrfUnlockData? { webauthnPrfUnlockData }
    func clearWebauthnPrfUnlockData() { webauthnPrfUnlockData = nil }

    func setKdfConfig(value: Kdf) { kdfConfig = value }
    func getKdfConfig() -> Kdf? { kdfConfig }
    func clearKdfConfig() { kdfConfig = nil }

    func setV2EncryptedMigrationsGracePeriodStart(value: V2EncryptedMigrationsGracePeriodStart) { v2EncryptedMigrationsGracePeriodStart = value }
    func getV2EncryptedMigrationsGracePeriodStart() -> V2EncryptedMigrationsGracePeriodStart? { v2EncryptedMigrationsGracePeriodStart }
    func clearV2EncryptedMigrationsGracePeriodStart() { v2EncryptedMigrationsGracePeriodStart = nil }
}


public final class NoNetworkTokens: ClientManagedTokens {
    public init() {}
    public func getAccessToken() async -> String? { nil }
}
