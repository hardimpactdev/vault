import AppKit
import VaultCore

/// Exercises Studio's local command boundary in the VM without an account,
/// browser host, biometric prompt, or user storage.
@MainActor enum StudioInteractionChecks {
    static func runIfRequested() -> Bool {
        guard ProcessInfo.processInfo.environment["VAULT_STUDIO_CHECK_INTERACTIONS"] == "1" else { return false }
        Task { await run(); exit(0) }
        NSApplication.shared.run()
        return true
    }

    private static func run() async {
        func make(_ id: String, _ state: String) -> StudioFixture {
            let fixture = StudioFixture(surface: StudioCatalog.surfaces.first { $0.id == id }!, state: state)
            fixture.prepareMac(); return fixture
        }
        var checks = 0
        func check(_ condition: Bool, _ label: String) {
            guard condition else { print("STUDIO_INTERACTION_FAILED|\(label)"); fflush(stdout); exit(1) }
            checks += 1
        }
        let fixture = make("detail", "ssh"), untouched = make("detail", "ssh")
        let vault = fixture.vault
        var login = LoginDraft(name: "Public edited login", username: "demo@example.com", password: "public")
        login.properties = EntryProperties(); login.properties?.favorite = true
        let saved = await vault.saveLogin(login, itemID: nil, revision: nil)
        check(saved && vault.items.contains { $0.name == login.name && $0.favorite }, "save-login")
        check(!untouched.vault.items.contains { $0.name == login.name }, "isolated-session")
        let note = RecordDraft(kind: .secureNote)
        var edited = note; edited.name = "Public saved note"; edited.notes = "Edited in Studio"
        let noteID = await vault.saveRecord(edited, itemID: nil, revision: nil)
        check(noteID != nil && vault.items.contains { $0.id == noteID && $0.notes == edited.notes }, "save-note")
        let trashed = await vault.setTrashed(itemID: noteID!, trashed: true)
        check(trashed && vault.trash.contains { $0.id == noteID }, "trash")
        let restored = await vault.setTrashed(itemID: noteID!, trashed: false)
        check(restored && vault.items.contains { $0.id == noteID }, "restore")
        vault.disableBiometrics(); check(!vault.biometricEnabled, "biometric-off")
        await vault.enableBiometrics(); check(vault.biometricEnabled, "biometric-on")
        vault.lock(); check(!vault.isUnlocked, "lock")
        let rejected = await vault.unlock(password: "incorrect")
        check(!rejected && !vault.isUnlocked, "password-negative-control")
        let unlocked = await vault.unlock(password: "studio")
        check(unlocked && vault.items.contains { $0.name == login.name }, "unlock-preserves-demo")
        let folder = await vault.saveFolder(name: "Public folder", folder: nil)
        check(folder != nil && vault.folders.contains { $0.id == folder }, "create-folder")
        let preview = try! vault.previewTags(.rename("Orbit", "Work"))
        let tagged = await vault.applyTags(preview)
        check(tagged.completed > 0 && !vault.items.contains { $0.tags.contains("Orbit") }, "rename-tags")
        let generated = try! vault.generatePassword(length: 24, symbols: true)
        check(generated.count == 24, "sdk-generator")
        let ssh = try! await vault.prepareSSHKey()
        check(!ssh.privateKey.isEmpty && !ssh.publicKey.isEmpty, "sdk-ssh-generator")
        let fresh = make("detail", "ssh")
        check(!fresh.vault.items.contains { $0.name == login.name }, "reset")
        let settings = MacLaunchAtLogin(); settings.setEnabled(true); check(settings.enabled, "startup-on")
        settings.setEnabled(false); check(!settings.enabled, "startup-off")
        let agent = MacSSHAgent(); agent.setEnabled(true); check(agent.enabled, "ssh-on")
        agent.setEnabled(false); check(!agent.enabled, "ssh-off")
        let filter = make("tag-filter", "selected")
        filter.tagFilter.match = .any; check(filter.tagFilter.match == .any, "filter-binding")
        print("STUDIO_INTERACTIONS|\(checks)|PASS"); fflush(stdout)
    }
}
