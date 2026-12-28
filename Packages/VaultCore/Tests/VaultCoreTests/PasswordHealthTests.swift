import XCTest
import BitwardenSdk
@testable import VaultCore

final class PasswordHealthTests: XCTestCase {
    private func item(_ id: String, _ password: String?, protected: Bool = false, allowed: Bool = true, login: Bool = true) -> VaultItem {
        VaultItem(id: id, name: "Public fixture", username: "public@example.com", password: password, notes: nil,
            uris: [], requiresMasterPassword: protected, isLogin: login, canViewSecrets: allowed)
    }
    func testOnlyAccessibleNonemptyLoginPasswordsAreAnalyzed() throws {
        let values = [item("a", "password"), item("b", "password", protected: true), item("c", "password", allowed: false),
            item("d", "password", login: false), item("e", ""), item("f", nil)]
        let inputs = values.compactMap(PasswordHealth.Input.init)
        XCTAssertEqual(inputs.map(\.id), ["a"])
        let report = try PasswordHealth.analyze(inputs, excluded: 4)
        XCTAssertEqual(report.checked, 1); XCTAssertEqual(report.excluded, 4)
        XCTAssertEqual(report.findings.first?.reuseCount, 1)
    }
    func testSDKStrengthAndReuseRemainIndependent() throws {
        let sdk = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        let strong = try sdk.generators().password(settings: PasswordGeneratorRequest(lowercase: true, uppercase: true,
            numbers: true, special: true, length: 32, avoidAmbiguous: true, minLowercase: 1, minUppercase: 1,
            minNumber: 1, minSpecial: 1, customRequiredChars: nil, customAllowedChars: nil, maxConsecutive: nil))
        let inputs = [item("weak", "password"), item("strong-a", strong), item("strong-b", strong)].compactMap(PasswordHealth.Input.init)
        let report = try PasswordHealth.analyze(inputs, excluded: 0)
        XCTAssertEqual(report.checked, 3); XCTAssertEqual(report.weakCount, 1); XCTAssertEqual(report.reusedCount, 2)
        XCTAssertEqual(report.findings.first { $0.id == "weak" }?.strength,
            sdk.auth().passwordStrength(password: "password", email: "public@example.com", additionalInputs: ["Public fixture", "public@example.com"]))
        XCTAssertEqual(report.findings.first { $0.id == "strong-a" }?.reuseCount, 2)
    }
    func testReuseUsesExactBytesAndDoesNotTrimOrNormalize() throws {
        let values = [item("a", "caf\u{00e9}"), item("b", "cafe\u{0301}"), item("c", "password"), item("d", "password "), item("e", "Password")]
        let report = try PasswordHealth.analyze(values.compactMap(PasswordHealth.Input.init), excluded: 0)
        XCTAssertEqual(report.reusedCount, 0)
        XCTAssertTrue(report.findings.allSatisfy { $0.reuseCount == 1 })
    }
    @MainActor func testLockAndItemChangesClearReportAndDiscardInFlightResults() async {
        let vault = isolatedVaultSession()
        vault.isUnlocked = true; vault.items = [item("a", "password")]
        await vault.refreshPasswordHealth()
        XCTAssertEqual(vault.passwordHealth?.weakCount, 1)
        vault.items = [item("b", "123456")]
        XCTAssertNil(vault.passwordHealth)
        let scan = Task { await vault.refreshPasswordHealth() }
        await Task.yield()
        vault.lock()
        await scan.value
        XCTAssertNil(vault.passwordHealth); XCTAssertFalse(vault.checkingPasswordHealth)
        await vault.refreshPasswordHealth()
        XCTAssertNil(vault.passwordHealth)
    }
    func testCancelledScanDoesNotProduceReport() async {
        let inputs = [item("a", "password")].compactMap(PasswordHealth.Input.init)
        let scan = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try PasswordHealth.analyze(inputs, excluded: 0)
        }
        do { _ = try await scan.value; XCTFail("Cancelled analysis succeeded") } catch { XCTAssertTrue(error is CancellationError) }
    }
}
