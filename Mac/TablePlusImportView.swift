import AppKit
import SwiftUI
import DesignKit
import VaultCore

/// Imports chosen TablePlus connections as personal Database entries. The user picks TablePlus's
/// `Connections.plist`; each password comes from TablePlus's keychain item, which macOS asks the
/// user to allow, and is saved through the same checked path as the Database editor.
struct TablePlusImportView: View {
    let vault: VaultSession
    @State private var connections: [TablePlusConnection] = []
    @State private var selected: Set<String> = []
    @State private var loadError: String?
    @State private var running = false
    @State private var results: [String: String] = [:]
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif

    /// Names of existing Database entries; an import skips these.
    private var existingNames: Set<String> {
        Set(vault.items.filter { $0.database != nil && $0.deletedAt == nil }.map(\.name))
    }

    private func choose() {
        #if VAULT_STUDIO
        connections = [TablePlusConnection(id: "public-tableplus", name: "Studio database",
            connection: DatabaseConnection(driver: "postgresql", host: "db.example.invalid", port: 5432,
                database: "demo", username: "demo", password: "", tls: "required"),
            problem: nil, summary: "db.example.invalid:5432/demo")]
        selected = []; results = [:]; loadError = nil; return
        #endif
        let panel = NSOpenPanel()
        panel.title = "Choose TablePlus connections"
        panel.message = "Select TablePlus's Connections.plist. Vault reads it once and keeps no copy."
        panel.allowedContentTypes = [.propertyList]
        panel.canChooseDirectories = false
        // The real home, not the sandbox container.
        if let home = getpwuid(getuid())?.pointee.pw_dir.map({ String(cString: $0) }) {
            let support = URL(fileURLWithPath: home).appendingPathComponent("Library/Application Support")
            let candidates = ["com.tinyapp.TablePlus/Data", "com.tinyapp.TablePlus-setapp/Data"]
            panel.directoryURL = candidates.map { support.appendingPathComponent($0) }
                .first { FileManager.default.fileExists(atPath: $0.path) } ?? support
        }
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            connections = try TablePlusConnection.parse(Data(contentsOf: url))
                .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
            selected = []; results = [:]; loadError = connections.isEmpty ? "No MySQL, MariaDB or PostgreSQL connections in this file." : nil
        } catch { loadError = (error as? VaultError)?.errorDescription ?? "This file could not be read." }
    }

    private func importSelected() {
        running = true
        Task {
            var batch = TablePlusImportBatch(existingNames: existingNames)
            for item in connections where selected.contains(item.id) {
                do {
                    results[item.id] = try await batch.importConnection(item) { found in
                        let id = item.id
                        #if VAULT_STUDIO
                        let password = "public-demo-password"
                        #else
                        let password = try await Task.detached { try TablePlusConnection.password(for: id) }.value
                        #endif
                        var connection = DatabaseConnection(driver: found.driver, host: found.host, port: found.port, database: found.database,
                                                            username: found.username, password: password, tls: found.tls)
                        connection.sshHost = found.sshHost; connection.sshPort = found.sshPort; connection.sshUser = found.sshUser
                        var draft = RecordDraft(kind: .secureNote)
                        draft.name = item.name
                        draft.notes = "Imported from TablePlus."
                        draft.database = connection
                        guard await vault.saveRecord(draft, itemID: nil, revision: nil) != nil else {
                            throw VaultError.message(vault.error ?? "Not saved")
                        }
                    }
                } catch {
                    results[item.id] = (error as? VaultError)?.errorDescription ?? "Keychain access failed"
                }
                if !vault.isUnlocked { break }
            }
            selected = []
            running = false
        }
    }

    var body: some View {
        KitSheet("Import from TablePlus", status: running ? "Importing…" : nil) {
            if connections.isEmpty {
                KitGroup(footer: "Vault reads the file once and keeps no copy. macOS asks you to allow each password TablePlus keeps in the keychain.") {
                    KitRow("Connections file", detail: "Connections.plist in TablePlus's data folder") {
                        Button("Choose…", action: choose).buttonStyle(.kit)
                    }
                }
                if let loadError { KitGroup { KitNotice(loadError, tone: .error) } }
            } else {
                KitGroup("\(connections.count) connection\(connections.count == 1 ? "" : "s")",
                         footer: "Vault adds the ones you select to your personal vault. Names already in Vault are skipped.") {
                    // The file order is fixed. Invalid rows can share a TablePlus ID.
                    ForEach(connections.indices, id: \.self) { index in row(connections[index]) }
                }
            }
        } actions: {
            Button("Done") { dismiss() }.buttonStyle(.kitSecondary).keyboardShortcut(.cancelAction).disabled(running)
            if !connections.isEmpty {
                Button(selected.isEmpty ? "Import" : "Import \(selected.count)", action: importSelected).buttonStyle(.kitPrimary)
                    .keyboardShortcut(.defaultAction).disabled(running || selected.isEmpty || !vault.isUnlocked)
            }
        }
        .frame(width: 560, height: 600)
        .vaultPrivate()
    }

    private func row(_ item: TablePlusConnection) -> some View {
        let note = results[item.id] ?? item.problem ?? (existingNames.contains(item.name) ? "Already in Vault" : nil)
        return HStack(alignment: .firstTextBaseline, spacing: 10) {
            Toggle(item.name, isOn: Binding(
                get: { selected.contains(item.id) },
                set: { if $0 { selected.insert(item.id) } else { selected.remove(item.id) } }
            ))
            .toggleStyle(.checkbox).labelsHidden()
            VStack(alignment: .leading, spacing: 1) {
                Text(verbatim: item.name).font(.kitBody)
                Text(verbatim: item.summary).font(.kitDetail).foregroundStyle(.secondary)
                if let note {
                    Text(note).font(.kitDetail).foregroundStyle(results[item.id] == "Imported" ? AnyShapeStyle(.secondary) : AnyShapeStyle(Color.orange))
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, Kit.rowInset)
        .padding(.vertical, 10)
        .disabled(item.connection == nil || running || existingNames.contains(item.name))
    }
}
