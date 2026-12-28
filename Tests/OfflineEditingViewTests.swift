import XCTest
import CryptoKit
import BitwardenSdk
import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif
@testable import Vault
@testable import VaultCore

@MainActor final class OfflineEditingViewTests: OfflineEditingFixture {
    func testAutomaticSyncDefersOpenLoginEditorAndPublishesOtherDraft() async throws {
        try await enqueue()
        let pending = try XCTUnwrap(vault.pendingItems.first)
        var other = draft
        other.name = "Other public draft"
        let queued = await vault.saveLogin(other, itemID: nil, revision: nil)
        XCTAssertTrue(queued)
        let editor = AnyView(LoginEditor(vault: vault, pending: pending).environment(\.scenePhase, .active))
        #if os(macOS)
        let host = NSHostingController(rootView: editor)
        let window = NSWindow(contentViewController: host)
        window.makeKeyAndOrderFront(nil)
        defer { window.orderOut(nil) }
        #else
        let host = UIHostingController(rootView: editor)
        let window = UIWindow(windowScene: try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene))
        window.rootViewController = host
        window.makeKeyAndVisible()
        defer { window.isHidden = true }
        #endif
        try await Task.sleep(for: .milliseconds(200))
        online = true
        await vault.sync(automatic: true)
        XCTAssertNil(vault.syncIssue)
        XCTAssertEqual(writes, 1)
        XCTAssertTrue(vault.items.contains { $0.name == other.name })
        XCTAssertEqual(try store.load()?.changes.map { $0.snapshot(in: vault.sessionGeneration) }, [pending.snapshot])
        XCTAssertEqual(vault.editorAccess(itemID: itemID, pending: pending, requires: \.canEdit), .allowed)
        host.rootView = AnyView(EmptyView())
        try await Task.sleep(for: .milliseconds(200))
        await vault.sync(automatic: true)
        XCTAssertEqual(writes, 2)
        XCTAssertFalse(vault.hasPendingChanges)
        XCTAssertEqual(vault.items.first { $0.id == itemID }?.password, draft.password)
    }

    func testOTPSearchClearsHiddenSelectionAndConfirmsTheExactAccount() async throws {
        let items = ["first", "second"].map {
            VaultItem(id: $0, name: "Example", username: "\($0)@example.org", password: nil,
                      notes: nil, uris: [], requiresMasterPassword: false, isLogin: true)
        }
        var selection = OTPLoginSelection()
        selection.id = items[0].id
        selection.filter("Example", in: items)
        let first = try XCTUnwrap(selection.selected(in: items))
        XCTAssertEqual(OTPSetupConfirmation(first, in: vault.sessionGeneration).title, "Save this code to Example (first@example.org)?")
        selection.filter("second", in: items)
        XCTAssertEqual(selection.candidates(in: items).map(\.id), ["second"])
        XCTAssertNil(selection.id)
        XCTAssertNil(selection.selected(in: items))
        selection.filter("", in: items)
        XCTAssertNil(selection.selected(in: items))
        selection.id = items[1].id
        let second = try XCTUnwrap(selection.selected(in: items))
        XCTAssertEqual(OTPSetupConfirmation(second, in: vault.sessionGeneration).title, "Save this code to Example (second@example.org)?")
        #if os(iOS)
        vault.items = items
        let setup = try OTPSetup(url: XCTUnwrap(URL(string: "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP")))
        for scheme in [ColorScheme.light, .dark] {
            let view = OTPSetupView(vault: vault, setup: setup)
            try await captureMoreTypes(view.environment(\.colorScheme, scheme), name: "OTP accounts \(scheme)")
        }
        #endif
    }

    #if os(macOS)
    func testMacSignOutWithPendingChangesStaysUnlockedKeepsRecentAndShowsError() async throws {
        try await enqueue()
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false)
        let history = AccessHistory(defaults: nil)
        history.record(.chrome, operation: .unlock, outcome: .allowed)
        var cleared = false
        await coordinator.signOut(history: history) { cleared = true }
        XCTAssertFalse(cleared)
        XCTAssertTrue(vault.isUnlocked); XCTAssertEqual(history.entries.count, 1)
        XCTAssertEqual(vault.error, "Sync or discard pending changes before signing out. They are saved only on this device.")
        XCTAssertNotNil(try store.load()); XCTAssertNotNil(vault.cache)

        // Discarding pending changes while another window holds the write lock still refuses without locking.
        let reviewed = try XCTUnwrap(vault.pendingItems.first).snapshot
        await vault.discardPendingChange(reviewed)
        XCTAssertNil(try store.load())
        let held = try recovery.acquire()
        await coordinator.signOut(history: history) { cleared = true }
        held.release()
        XCTAssertFalse(cleared)
        XCTAssertTrue(vault.isUnlocked); XCTAssertEqual(history.entries.count, 1)
        XCTAssertEqual(vault.error, "Vault is saving in another window. Try again when it finishes.")

        // Once clear, sign-out proceeds, locks Vault and wipes Recent.
        await coordinator.signOut(history: history) { cleared = true }
        XCTAssertTrue(cleared)
        XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(history.entries.isEmpty)
        XCTAssertNil(vault.cache); XCTAssertNil(vault.error)
    }

    #endif
    func testTagsOfflineCoalesceSurviveRelaunchAndPublishWithoutPlaintext() async throws {
        var properties = EntryProperties(item: try XCTUnwrap(vault.items.first))
        try properties.setTags(["Orbit", "Laravel Cloud"])
        let saved = await vault.saveProperties(properties, itemID: itemID, revision: revision)
        XCTAssertNotNil(saved, vault.error ?? "")
        XCTAssertEqual(vault.displayItems.first?.tags, ["Orbit", "Laravel Cloud"])
        XCTAssertEqual(vault.items.first?.tags, [])
        let pending = try XCTUnwrap(vault.pendingItems.first)
        properties = EntryProperties(item: try XCTUnwrap(vault.displayItems.first))
        try properties.setTags(["Orbit", "Production"])
        let edited = await vault.savePendingProperties(properties, pending: pending)
        XCTAssertTrue(edited)
        XCTAssertEqual(try store.load()?.changes.count, 1)
        let diskText = String(decoding: try operationBytes(), as: UTF8.self)
        for name in ["Orbit", "Production", VaultTags.fieldName] { XCTAssertFalse(diskText.contains(name)) }
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            try await captureMoreTypes(PendingChangesView(vault: vault, focusedID: pending.id).environment(\.scenePhase, .active).environment(\.colorScheme, scheme), name: "Tags pending \(name)")
        }
        vault.lock(); XCTAssertTrue(vault.displayItems.isEmpty)
        vault = session(); await vault.unlock(password: TEST_PASSWORD)
        XCTAssertEqual(vault.displayItems.first?.tags, ["Orbit", "Production"])
        online = true; await vault.sync()
        XCTAssertEqual(writes, 1); XCTAssertFalse(vault.hasPendingChanges)
        XCTAssertEqual(vault.items.first?.tags, ["Orbit", "Production"])
    }

    func testFolderEffectiveStateIncludesUncertainMemberWhenIsolated() async throws {
        let folder = try await folderFixture(two: false)
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .trash)
        var queue = try XCTUnwrap(store.load())
        var job = try XCTUnwrap(queue.folderDeletions.first)
        XCTAssertEqual(job.effectiveState, .queued)
        XCTAssertThrowsError(try job.transition(to: .uncertain))
        try job.submit(0)
        XCTAssertEqual(job.effectiveState, .uncertain)
        XCTAssertTrue(job.status.contains("not confirmed"))
        job = corruptMember(job, .submittedTrash(source: Data("damaged".utf8)))
        queue.folderDeletions = [job]
        try seed(queue) // Inject invalid disk data outside the validated writer.
        await vault.refreshPendingChanges()
        XCTAssertEqual(vault.isolatedPending.first?.state, .uncertain)
        XCTAssertEqual(vault.isolatedPending.first?.kind, .folder)
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            try await captureMoreTypes(PendingChangesView(vault: vault).environment(\.colorScheme, scheme),
                                       name: "Uncertain isolated folder \(name)")
        }
    }

    func testFolderDeletionPublicLayouts() async throws {
        let folder = try await folderFixture()
        let preview = try vault.previewFolderDeletion(folder)
        let empty = FolderDeletionPreview(session: preview.session, folder: folder, entries: [])
        let mixed = FolderDeletionPreview(session: preview.session, folder: folder, entries: [preview.entries[0],
            .init(id: "trashed", name: "Older public note", source: preview.entries[0].source, alreadyTrashed: true, issue: nil)])
        let blocked = FolderDeletionPreview(session: preview.session, folder: folder, entries: [
            .init(id: itemID, name: "Restricted entry", source: preview.entries[0].source, alreadyTrashed: false, issue: "Sync or resolve this entry's pending edit first.")])
        #if os(iOS)
        // Keep one window for the whole sequence. Each preview needs a fresh
        // SwiftUI identity so its destination and result don't carry over.
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let previous = scene.windows.first(where: \.isKeyWindow)
        let window = UIWindow(windowScene: scene)
        let host = UIHostingController(rootView: AnyView(EmptyView()))
        window.rootViewController = host
        window.makeKeyAndVisible()
        defer {
            window.isHidden = true
            window.rootViewController = nil
            previous?.makeKey()
        }
        let renderer = UIGraphicsImageRenderer(bounds: window.bounds)
        #endif

        func snapshot<V: View>(_ content: V, name: String) async throws {
            #if os(iOS)
            host.rootView = AnyView(content.environment(\.scenePhase, .active).unredacted().id(name))
            window.layoutIfNeeded()
            try await Task.sleep(for: .milliseconds(200))
            let png = renderer.pngData { _ in
                XCTAssertTrue(window.drawHierarchy(in: window.bounds, afterScreenUpdates: false), name)
            }
            let attachment = XCTAttachment(data: png, uniformTypeIdentifier: "public.png")
            attachment.name = name
            attachment.lifetime = .keepAlways
            add(attachment)
            #else
            try await captureMoreTypes(content, name: name)
            #endif
        }

        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            func capture<V: View>(_ view: V, _ title: String) async throws {
                try await snapshot(view.environment(\.colorScheme, scheme), name: "Folder deletion \(title) \(name)")
            }
            try await capture(FoldersView(vault: vault), "folders")
            try await capture(FolderEditorView(vault: vault, folder: folder), "editor")
            try await capture(FolderDeletionView(vault: vault, preview: preview), "keep")
            try await capture(FolderDeletionView(vault: vault, preview: preview, destination: .trash), "trash")
            try await capture(FolderDeletionView(vault: vault, preview: empty), "empty")
            try await capture(FolderDeletionView(vault: vault, preview: mixed), "includes trash")
            try await capture(FolderDeletionView(vault: vault, preview: blocked), "blocked")
            try await capture(FolderDeletionView(vault: vault, preview: preview, result: .init(id: nil, completed: 2, total: 2, deleted: true, issue: nil)), "done")
            try await capture(FolderDeletionView(vault: vault, preview: preview, result: .init(id: preview.id, completed: 1, total: 2, deleted: false, issue: PendingFolderDeletion.changed.localizedDescription)), "partial")
            try await capture(FolderDeletionView(vault: vault, preview: preview, result: .init(id: nil, completed: 0, total: 2, deleted: false, issue: PendingFolderDeletion.changed.localizedDescription)), "stale")
        }
        _ = await vault.deleteFolder(preview, destination: .noFolder)
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            try await snapshot(PendingChangesView(vault: vault).environment(\.colorScheme, scheme), name: "Folder deletion pending \(name)")
        }
        var queue = try XCTUnwrap(try store.load())
        for state in [VaultPendingChanges.Change.State.conflict, .uncertain] {
            try queue.folderDeletions[0].transition(to: state == .uncertain ? .queued : state)
            if state == .uncertain { try queue.folderDeletions[0].submit(0) }
            try seed(queue); await vault.refreshPendingChanges()
            for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
                try await snapshot(PendingChangesView(vault: vault).environment(\.colorScheme, scheme), name: "Folder deletion pending \(state.rawValue) \(name)")
            }
        }
    }

    func testTagManagementPublicLayouts() async throws {
        let ids = try await tagManagementFixture()
        let assigned = await vault.applyTags(try vault.previewTags(.assign("Orbit", ids))); XCTAssertTrue(assigned.complete)
        let other = await vault.applyTags(try vault.previewTags(.assign("Laravel Cloud", [itemID]))); XCTAssertTrue(other.complete)
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            func capture<V: View>(_ view: V, _ title: String) async throws {
                try await captureMoreTypes(view.environment(\.colorScheme, scheme), name: "Tag management \(title) \(name)")
            }
            try await capture(TagFilterView(vault: vault, filter: .constant(VaultTagFilter())), "filter entry point")
            try await capture(TagManagementView(vault: vault), "list")
            try await capture(TagOperationEditor(vault: vault, tag: "Orbit"), "rename")
            try await capture(TagOperationEditor(vault: vault, tag: "Orbit", action: .merge), "merge")
            try await capture(TagOperationEditor(vault: vault, tag: "Orbit", action: .remove), "delete")
            try await capture(TagAssignmentView(vault: vault), "assignment")
            for operation in [VaultTagOperation.rename("Orbit", "Project"), .merge("Orbit", "Laravel Cloud"), .remove("Orbit"), .assign("Production", ids)] {
                let preview = try vault.previewTags(operation)
                try await capture(TagChangePreviewView(vault: vault, preview: preview), operation.title)
            }
            let preview = try vault.previewTags(.remove("Orbit"))
            try await capture(TagChangePreviewView(vault: vault, preview: preview,
                initialResult: VaultTagResult(completed: 1, total: 2, issue: "An entry changed since the preview. Review the remaining entries again.")), "partial result")
            try await capture(TagChangePreviewView(vault: vault, preview: preview,
                initialResult: VaultTagResult(completed: 2, total: 2, issue: nil)), "success result")
            let empty = try vault.previewTags(.assign("Orbit", ids))
            try await capture(TagChangePreviewView(vault: vault, preview: empty), "unchanged")
        }
    }

    func testTagConflictChoicePreservesServerCustomFields() async throws {
        let original = try XCTUnwrap(vault.items.first)
        var local = EntryProperties(item: original)
        try local.setTags(["Orbit", "Local"])
        let saved = await vault.saveProperties(local, itemID: itemID, revision: revision)
        XCTAssertNotNil(saved)
        var remote = EntryProperties(item: original)
        remote.fields.append(CustomFieldDraft(name: "Remote field", value: "Remote value", type: .hidden))
        try remote.setTags(["Server"])
        let payload = try await EntryProperties.payload(raw: data(server[0]), draft: remote, client: sdk)
        server[0] = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        online = true; await vault.sync()
        let review = try vault.conflictReview(for: XCTUnwrap(vault.pendingItems.first))
        XCTAssertEqual(Set(review.differences), [.tags, .fields])
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            try await captureMoreTypes(ConflictReviewView(vault: vault, review: review).environment(\.colorScheme, scheme), name: "Tags conflict \(name)")
        }
        var selected = choices(review); selected[.tags] = .local
        let resolved = await vault.resolveConflict(review, choices: selected)
        XCTAssertTrue(resolved, vault.error ?? "")
        XCTAssertEqual(vault.displayItems.first?.tags, ["Orbit", "Local"])
        XCTAssertEqual(vault.displayItems.first?.fieldsWithoutTags.first?.value, "Remote value")
        await vault.sync()
        XCTAssertEqual(writes, 1); XCTAssertFalse(vault.hasPendingChanges)
        XCTAssertEqual(vault.items.first?.tags, ["Orbit", "Local"])
        XCTAssertEqual(vault.items.first?.fieldsWithoutTags.first?.value, "Remote value")
    }

    func testReservedCustomFieldStaysEditableAndCannotBecomeATag() async throws {
        var properties = EntryProperties()
        properties.fields.append(CustomFieldDraft(name: "Label", value: "[]", type: .hidden))
        let id = properties.fields[0].id
        properties.fields[0].name = VaultTags.fieldName
        XCTAssertFalse(properties.fields[0].isTagMarker)
        XCTAssertTrue(properties.fields[0].usesReservedName)
        let issue = try XCTUnwrap(properties.reservedNameIssue)
        XCTAssertTrue(issue.contains(VaultTags.fieldName))
        do {
            _ = try await EntryProperties.payload(raw: data(server[0]), draft: properties, client: sdk)
            XCTFail("A valid JSON value must not let an ordinary field become a marker")
        } catch { XCTAssertEqual(error.localizedDescription, issue) }
        try properties.setTags(["Public"])
        XCTAssertEqual(properties.tags, ["Public"])
        XCTAssertEqual(properties.fields.filter { !$0.isTagMarker }.map(\.id), [id])
        for scheme in [ColorScheme.light, .dark] {
            let view = VStack(spacing: 16) {
                EntryPropertiesSection(vault: vault, draft: .constant(properties), newTag: .constant(""))
            }.padding().environment(\.colorScheme, scheme)
            try await captureMoreTypes(view, name: "Reserved name \(scheme)")
        }
        properties.fields[0].name = "Label"
        XCTAssertNil(properties.reservedNameIssue)
        properties.fields.removeAll { $0.id == id }
        XCTAssertEqual(properties.tags, ["Public"])
    }

    #if os(iOS)
    // Mounting PasswordSaveView starts its own sync. Complete it before
    // changing the fixture's server response or issuing the next retry.
    private func waitForPasswordSaveRefresh() async throws {
        let deadline = ContinuousClock.now + .seconds(5)
        while vault.isSyncing && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertFalse(vault.isSyncing)
    }

    #endif
    func testAutoFillPasswordSaveRequiresRetryAfterCompetingSnapshot() async throws {
        vault.lock()
        vault = session(readScope: .autoFill(recordID: nil))
        await vault.unlock(password: TEST_PASSWORD)
        online = true
        let previous = try XCTUnwrap(OfflineProtocol.handler)
        let newer = try cache([])
        OfflineProtocol.handler = { [self] request in
            if request.url?.path == "/api/sync" { disk = newer }
            return try previous(request)
        }
        let outcome = await vault.sync()
        XCTAssertEqual(outcome, .interrupted)
        XCTAssertEqual(disk, newer)
        XCTAssertNil(vault.error)
        XCTAssertNil(vault.syncIssue)
        XCTAssertEqual(PasswordSave.readiness(of: vault, outcome: outcome), .retry(nil))
        #if os(iOS)
        let request = PasswordSaveRequest(service: draft.websites, username: draft.username, password: draft.password)
        for scheme in [ColorScheme.light, .dark] {
            disk = try cache(server)
            let view = PasswordSaveView(vault: vault, request: request, save: { _, _ in XCTFail() }, cancel: {})
            try await captureMoreTypes(view.environment(\.colorScheme, scheme), name: "AutoFill interrupted \(scheme)")
            try await waitForPasswordSaveRefresh()
        }
        #endif
        OfflineProtocol.handler = previous
        let retried = await vault.sync()
        XCTAssertEqual(retried, .adopted)
        XCTAssertEqual(PasswordSave.readiness(of: vault, outcome: retried), .ready)
    }

    func testAutoFillPasswordSaveOffersRetryWhenSyncFails() async throws {
        vault.lock()
        vault = session(readScope: .autoFill(recordID: nil))
        await vault.unlock(password: TEST_PASSWORD)
        XCTAssertEqual(PasswordSave.readiness(of: vault, outcome: nil), .waiting)
        let failed = await vault.sync()
        XCTAssertEqual(failed, .failed)
        XCTAssertTrue(vault.isUnlocked)
        XCTAssertNil(vault.error)
        XCTAssertEqual(PasswordSave.readiness(of: vault, outcome: failed), .retry(.offline))
        #if os(iOS)
        let request = PasswordSaveRequest(service: draft.websites, username: draft.username, password: draft.password)
        for scheme in [ColorScheme.light, .dark] {
            let view = PasswordSaveView(vault: vault, request: request, save: { _, _ in XCTFail() }, cancel: {})
            try await captureMoreTypes(view.environment(\.colorScheme, scheme), name: "AutoFill offline \(scheme)")
            try await waitForPasswordSaveRefresh()
        }
        #endif
        online = true
        let result = await vault.sync()
        XCTAssertEqual(result, .adopted)
        XCTAssertEqual(PasswordSave.readiness(of: vault, outcome: result), .ready)
        vault.error = "Public error"
        XCTAssertEqual(PasswordSave.readiness(of: vault, outcome: result), .retry(nil))
        vault.lock()
        XCTAssertEqual(PasswordSave.readiness(of: vault, outcome: result), .waiting)
    }

    func testUnsupportedPendingDraftsDoNotBlockValidDraftOrFolderRecovery() async throws {
        let folder = try await folderFixture(two: false)
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .trash)
        try await enqueue(existing: false)
        var queue = try XCTUnwrap(store.load())
        let valid = try XCTUnwrap(queue.changes.first)
        let database = try await databasePayload()
        let invalid = [database, Data("unreadable".utf8)]
        queue.changes = invalid.map { .init(id: UUID(), kind: .create, payload: $0) } + [valid]
        try seed(queue)
        vault.lock()
        vault = session()
        await vault.unlock(password: TEST_PASSWORD)
        XCTAssertNotNil(vault.pendingIssue)
        XCTAssertEqual(vault.pendingItems.map(\.id), [valid.id])
        XCTAssertTrue(vault.canReviewPending(try XCTUnwrap(vault.pendingItems.first)))
        XCTAssertEqual(vault.pendingFolders.map(\.name), [folder.name])
        online = true
        await vault.sync(force: true)
        XCTAssertEqual(writes, 3) // Create login, trash folder member, delete folder.
        XCTAssertEqual(vault.items.map(\.name), [draft.name])
        XCTAssertTrue(vault.folders.isEmpty)
        XCTAssertTrue(vault.pendingFolders.isEmpty)
        XCTAssertTrue(vault.pendingItems.isEmpty)
        XCTAssertNotNil(vault.pendingIssue)
        XCTAssertEqual(try store.load()?.changes.map(\.payload), invalid)
        XCTAssertEqual(vault.isolatedPending.map(\.reason), [.database, .damaged])
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            try await captureMoreTypes(PendingChangesView(vault: vault).environment(\.colorScheme, scheme),
                                       name: "Isolated drafts \(name)")
        }
        XCTAssertFalse(recovery.required)
    }

    func testMoreTypesPublicLayouts() async throws {
        for kind in [RecordKind.card, .identity] {
            var local = try await useRecord(kind)
            let field = kind == .card ? "number" : "passportNumber"
            local.values[field] = "Local public fixture"
            let result = await vault.saveRecord(local, itemID: itemID, revision: revision); XCTAssertNotNil(result)
            try await captureMoreTypes(RecordEditor(vault: vault, kind: kind, item: vault.displayItems.first), name: "\(kind.title) pending editor")
            server[0]["revisionDate"] = "2026-10-12T01:00:00Z"; online = true; await vault.sync()
            let review = try vault.conflictReview(for: XCTUnwrap(vault.pendingItems.first))
            try await captureMoreTypes(ConflictReviewView(vault: vault, review: review), name: "\(kind.title) conflict masked")
            await vault.discardPendingChange(review.pending.snapshot)
        }
        let (review, _, _) = try await makeSSHConflict()
        try await captureMoreTypes(ConflictReviewView(vault: vault, review: review), name: "SSH conflict fingerprint")
        await vault.discardPendingChange(review.pending.snapshot)
        try await captureMoreTypes(SSHKeyEditor(vault: vault, item: vault.items.first), name: "SSH editor")
    }

    #if os(iOS)
    private final class SnapshotHost<Content: View>: UIHostingController<Content> {
        private(set) var hasAppeared = false

        override func viewDidAppear(_ animated: Bool) {
            super.viewDidAppear(animated)
            hasAppeared = true
        }
    }
    #endif
    private func captureMoreTypes<V: View>(_ content: V, name: String) async throws {
        let view = content.environment(\.scenePhase, .active).unredacted()
        #if os(macOS)
        let host = NSHostingController(rootView: AnyView(view))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 720, height: 720), styleMask: [.titled], backing: .buffered, defer: false)
        window.contentViewController = host; window.makeKeyAndOrderFront(nil)
        try await Task.sleep(for: .milliseconds(200)); host.view.layoutSubtreeIfNeeded()
        let bitmap = try XCTUnwrap(host.view.bitmapImageRepForCachingDisplay(in: host.view.bounds))
        host.view.cacheDisplay(in: host.view.bounds, to: bitmap)
        let attachment = XCTAttachment(data: try XCTUnwrap(bitmap.representation(using: .png, properties: [:])), uniformTypeIdentifier: "public.png")
        // Ordering out a Mac window can leave its editor mounted. Dismiss
        // the fixture before the next step attempts to publish its draft.
        host.rootView = AnyView(EmptyView())
        host.view.layoutSubtreeIfNeeded()
        window.orderOut(nil)
        #else
        let host = SnapshotHost(rootView: view)
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene)
        window.rootViewController = host
        window.makeKeyAndVisible()
        let updates = UIUpdateLink(view: host.view)
        defer {
            updates.isEnabled = false
            window.isHidden = true
            window.rootViewController = nil
        }
        host.view.frame = window.bounds
        window.layoutIfNeeded()
        // The first commit can precede viewDidAppear. Tearing down the window
        // then interrupts UIKit's appearance transition and can miss the expanded draft.
        let frame = XCTestExpectation(description: "Layout for \(name)")
        updates.addAction(to: .afterCATransactionCommit) { [weak host] link, _ in
            guard host?.hasAppeared == true else { return }
            link.isEnabled = false
            frame.fulfill()
        }
        updates.requiresContinuousUpdates = true
        updates.isEnabled = true
        guard await XCTWaiter.fulfillment(of: [frame], timeout: 10) == .completed else {
            return XCTFail("No frame committed after appearance for \(name)")
        }
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in
            XCTAssertTrue(window.drawHierarchy(in: window.bounds, afterScreenUpdates: false), name)
        }
        let attachment = XCTAttachment(image: image)
        #endif
        attachment.name = name; attachment.lifetime = .keepAlways; add(attachment)
    }

    func testUnknownWebsitePoliciesStayDistinctInConflictReview() async throws {
        func version(_ policy: Int) throws -> [String: Any] {
            var object = server[0]
            var login = try XCTUnwrap(object["login"] as? [String: Any])
            var records = try XCTUnwrap(login["uris"] as? [[String: Any]])
            records[0]["match"] = policy
            login["uris"] = records
            object["login"] = login
            return object
        }
        let local = try version(98)
        server[0] = try version(99)
        disk = try cache(server)
        var queue = try VaultPendingChanges(vault: disk)
        queue.changes = [.init(id: UUID(), kind: .update(itemID: itemID, revision: revision), payload: try data(local), state: .conflict)]
        try seed(queue)
        vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
        let review = try vault.conflictReview(for: XCTUnwrap(vault.pendingItems.first))
        XCTAssertEqual(review.differences, [.websites])
        let left = VaultConflict.Websites(review.pending.item), right = VaultConflict.Websites(review.server)
        XCTAssertFalse(left.incomplete); XCTAssertFalse(right.incomplete)
        XCTAssertEqual(left.rows.first?.address, right.rows.first?.address)
        XCTAssertEqual(left.rows.first?.label, "Unknown (98)\nNo AutoFill")
        XCTAssertEqual(right.rows.first?.label, "Unknown (99)\nNo AutoFill")
        XCTAssertFalse(VaultConflict.Field.websites.differs(review.server, review.server))
        for scheme in [ColorScheme.light, .dark] {
            try await captureMoreTypes(ConflictReviewView(vault: vault, review: review).environment(\.colorScheme, scheme),
                                       name: "Website conflict \(scheme)")
        }
    }

    func testConflictComparisonPublicLayout() async throws {
        let review = try await makeConflict()
        let view = ConflictReviewView(vault: vault, review: review).environment(\.scenePhase, .active).unredacted()
        #if os(macOS)
        let host = NSHostingController(rootView: view)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 720, height: 720), styleMask: [.titled], backing: .buffered, defer: false)
        window.contentViewController = host; window.setContentSize(NSSize(width: 720, height: 720)); window.makeKeyAndOrderFront(nil)
        try await Task.sleep(for: .milliseconds(200)); host.view.layoutSubtreeIfNeeded()
        let bitmap = try XCTUnwrap(host.view.bitmapImageRepForCachingDisplay(in: host.view.bounds))
        host.view.cacheDisplay(in: host.view.bounds, to: bitmap)
        let attachment = XCTAttachment(data: try XCTUnwrap(bitmap.representation(using: .png, properties: [:])), uniformTypeIdentifier: "public.png")
        window.orderOut(nil)
        #else
        let host = UIHostingController(rootView: view)
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene); window.rootViewController = host; window.makeKeyAndVisible()
        host.view.frame = window.bounds; try await Task.sleep(for: .milliseconds(200)); host.view.layoutIfNeeded()
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
        let attachment = XCTAttachment(image: image); window.isHidden = true
        #endif
        attachment.name = "Conflict comparison public fixture"; attachment.lifetime = .keepAlways; add(attachment)
    }

    func testOpenDetailShowsLocalFieldAndReviewAction() async throws {
        let original = try XCTUnwrap(vault.items.first)
        #if os(macOS)
        let view = MacContentView(vault: vault, selection: original.id).environment(\.scenePhase, .active).unredacted().frame(width: 1100, height: 850)
        let host = NSHostingController(rootView: view)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1100, height: 850), styleMask: [.titled], backing: .buffered, defer: false)
        window.contentViewController = host; window.setContentSize(NSSize(width: 1100, height: 850)); window.makeKeyAndOrderFront(nil)
        #else
        let view = ContentView(vault: vault, selection: original.id).environment(\.scenePhase, .active).unredacted()
        let host = UIHostingController(rootView: view)
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene); window.rootViewController = host; window.makeKeyAndVisible()
        host.view.frame = window.bounds
        #endif
        try await Task.sleep(for: .milliseconds(100))
        var changed = draft; changed.notes = "Public offline change visible immediately"
        var properties = EntryProperties(item: original)
        properties.fields.append(CustomFieldDraft(name: "Public new field", value: "Visible local value"))
        changed.properties = properties
        let saved = await vault.saveLogin(changed, itemID: itemID, revision: revision)
        XCTAssertTrue(saved, vault.error ?? "")
        try await Task.sleep(for: .milliseconds(200))
        #if os(macOS)
        host.view.layoutSubtreeIfNeeded()
        let bitmap = try XCTUnwrap(host.view.bitmapImageRepForCachingDisplay(in: host.view.bounds))
        host.view.cacheDisplay(in: host.view.bounds, to: bitmap)
        let attachment = XCTAttachment(data: try XCTUnwrap(bitmap.representation(using: .png, properties: [:])), uniformTypeIdentifier: "public.png")
        window.orderOut(nil)
        #else
        host.view.layoutIfNeeded()
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
        let attachment = XCTAttachment(image: image); window.isHidden = true
        #endif
        attachment.name = "Open detail local field public fixture"; attachment.lifetime = .keepAlways; add(attachment)
    }

    func testPendingLayoutWithPublicFixture() async throws {
        try await enqueue(); server[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        online = true; await vault.sync()
        let view = PendingChangesView(vault: vault).environment(\.scenePhase, .active).unredacted()
        #if os(macOS)
        let host = NSHostingController(rootView: view)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 580, height: 620), styleMask: [.titled], backing: .buffered, defer: false)
        window.contentViewController = host; window.makeKeyAndOrderFront(nil)
        try await Task.sleep(for: .milliseconds(150)); host.view.layoutSubtreeIfNeeded()
        let bitmap = try XCTUnwrap(host.view.bitmapImageRepForCachingDisplay(in: host.view.bounds))
        host.view.cacheDisplay(in: host.view.bounds, to: bitmap)
        let attachment = XCTAttachment(data: try XCTUnwrap(bitmap.representation(using: .png, properties: [:])), uniformTypeIdentifier: "public.png")
        window.orderOut(nil)
        #else
        let host = UIHostingController(rootView: view)
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene); window.rootViewController = host; window.makeKeyAndVisible()
        host.view.frame = window.bounds; try await Task.sleep(for: .milliseconds(150)); host.view.layoutIfNeeded()
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
        let attachment = XCTAttachment(image: image); window.isHidden = true
        #endif
        attachment.name = "Pending changes public fixture"; attachment.lifetime = .keepAlways; add(attachment)
    }

    private func checkUpgrade(_ type: UInt8) async throws {
        for edited in [false, true] {
            online = false
            let payload = try await olderEditorPayload(type, edited: edited)
            let original = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
            XCTAssertEqual(try XCTUnwrap(original["lastKnownRevisionDate"] as? String), original["revisionDate"] as? String)
            try legacyFile([oldDraft(payload)], version: 1)
            let before = writes
            vault.lock(); vault = session(); await vault.unlock(password: TEST_PASSWORD)
            online = true; await vault.sync(force: true)
            XCTAssertEqual(writes, before)
            XCTAssertTrue(vault.pendingItems.isEmpty)
            XCTAssertTrue(try XCTUnwrap(store.load()).changes.isEmpty)
            XCTAssertEqual(vault.isolatedPending.map(\.reason), [.legacy])
            let issue = try XCTUnwrap(vault.isolatedPending.first)
            let opened = await vault.reviewLegacy(issue)
            let review = try XCTUnwrap(opened, vault.error ?? "")
            XCTAssertEqual(review.item.favorite, edited)
            XCTAssertTrue(vault.canRevealLegacy(review))
            if edited {
                XCTAssertEqual(review.item.tags, ["Public"])
                XCTAssertEqual(review.item.fields[0].value, "private field")
            }
            if type == 1 && !edited {
                for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
                    try await captureMoreTypes(PendingChangesView(vault: vault).environment(\.colorScheme, scheme),
                                               name: "R20 legacy \(name)")
                    try await captureMoreTypes(PendingChangesView(vault: vault, legacy: review).environment(\.colorScheme, scheme),
                                               name: "R20 review \(name)")
                }
            }
            XCTAssertFalse(FileManager.default.fileExists(atPath: pendingURL.path))
            XCTAssertEqual(try store.load()?.reviews.first?.payload, payload)
            let saved = await vault.saveLegacyAsNew(review)
            XCTAssertTrue(saved, vault.error ?? "")
            XCTAssertFalse(vault.canRevealLegacy(review))
            let copy = try XCTUnwrap(store.load()?.changes.first)
            try copy.validateMetadata()
            XCTAssertNil(copy.itemID); XCTAssertNil(copy.revision)
            XCTAssertEqual(copy.state, .queued)
            let result = try XCTUnwrap(JSONSerialization.jsonObject(with: copy.payload) as? [String: Any])
            XCTAssertNil(result["lastKnownRevisionDate"])
            XCTAssertNotEqual(result["id"] as? String, original["id"] as? String)
            for key in ["key", "login", "secureNote", "card", "identity", "sshKey", "fields", "passwordHistory",
                        "favorite", "futureEncryptedField"] where original[key] != nil {
                XCTAssertEqual(result[key] as? NSObject, original[key] as? NSObject, key)
            }
            XCTAssertTrue(vault.isolatedPending.isEmpty)
            XCTAssertEqual(writes, before)
            await vault.sync(force: true); await vault.sync(force: true)
            XCTAssertEqual(writes, before + 1)
            XCTAssertNil(try store.load())
        }
    }

    func testR20LegacyLogin() async throws { try await checkUpgrade(1) }

    func testR20LegacyNote() async throws { try await checkUpgrade(2) }

    func testR20LegacyCard() async throws { try await checkUpgrade(3) }

    func testR20LegacyIdentity() async throws { try await checkUpgrade(4) }

    func testR20LegacySSHKey() async throws { try await checkUpgrade(5) }

    func testR20CollapsedPendingRowsDoNotReadTheFile() async throws {
        try await enqueue()
        var queue = try XCTUnwrap(store.load())
        let source = queue.changes[0]
        for _ in 0..<12 {
            queue.changes.append(.init(id: UUID(), kind: .create, payload:
                try await LoginDraft.payload(raw: nil, draft: draft, client: sdk)))
        }
        try seed(queue)
        var loads = 0
        vault.lock()
        vault = session(readPending: { url in loads += 1; return try Data(contentsOf: url) })
        await vault.unlock(password: TEST_PASSWORD)
        let pending = try XCTUnwrap(vault.pendingItems.first)
        XCTAssertEqual(pending.id, source.id)
        loads = 0
        for item in vault.pendingItems { XCTAssertTrue(vault.canDisplayPending(item)) }
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            try await captureMoreTypes(PendingChangesView(vault: vault).environment(\.colorScheme, scheme),
                                       name: "R20 collapsed \(name)")
        }
        XCTAssertEqual(loads, 0)
        queue.changes[0].editVersion = UUID()
        try seed(queue)
        XCTAssertFalse(vault.canReviewPending(pending))
        XCTAssertGreaterThan(loads, 0)
    }

    func testFolderOnlyCountAndMixedPendingOperations() async throws {
        let folder = try await folderFixture()
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .trash)
        XCTAssertEqual(vault.pendingOperationCount, 1)
        XCTAssertTrue(vault.hasPendingChanges)
        XCTAssertNil(vault.pendingIssue)
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            let view = VStack {
                VaultSyncStatus(vault: vault)
                #if os(macOS)
                VaultSidebar(vault: vault, nav: VaultNavigation(), lock: {}).frame(width: 220, height: 640)
                #else
                if UIDevice.current.userInterfaceIdiom == .pad {
                    HStack {
                        VaultSidebar(vault: vault, nav: VaultNavigation(), lock: {}).frame(width: 260)
                        SettingsGroups(vault: vault, lock: {})
                    }
                } else { SettingsGroups(vault: vault, lock: {}) }
                #endif
            }.padding().background(.background)
            try await captureMoreTypes(view.environment(\.colorScheme, scheme), name: "R19 counts \(name)")
        }
        try await enqueue(existing: false)
        XCTAssertEqual(vault.pendingOperationCount, 2)
        XCTAssertNil(vault.pendingIssue)
    }

    func testDamagedFolderMemberIsolatedAcrossRewrapAndCheckedOnDiscard() async throws {
        let folder = try await folderFixture(two: false)
        _ = await vault.deleteFolder(try vault.previewFolderDeletion(folder), destination: .trash)
        try await enqueue(existing: false)
        var queue = try XCTUnwrap(store.load())
        var job = try XCTUnwrap(queue.folderDeletions.first)
        let original = job
        job = corruptMember(job, .pendingTrash(source: Data("bad source".utf8)))
        queue.folderDeletions = [job]
        try seed(queue) // Inject invalid disk data outside the validated writer.
        try await changeMasterPassword()
        let issue = try XCTUnwrap(vault.isolatedPending.first)
        XCTAssertEqual(issue.kind, .folder)
        XCTAssertEqual(issue.itemID, folder.id)
        XCTAssertEqual(issue.id, job.id)
        XCTAssertEqual(issue.state, job.state)
        XCTAssertEqual(issue.reason, .damaged)
        XCTAssertTrue(vault.pendingFolders.isEmpty)
        XCTAssertEqual(vault.pendingItems.count, 1)
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            try await captureMoreTypes(PendingChangesView(vault: vault).environment(\.colorScheme, scheme),
                                       name: "Isolated folder \(name)")
        }
        online = true; await vault.sync(force: true)
        XCTAssertEqual(writes, 1); XCTAssertEqual(serverFolders.count, 1)
        queue = try XCTUnwrap(store.load())
        // Replacing the damaged job must invalidate the old discard dialog.
        queue.folderDeletions = [original]
        try seed(queue)
        await vault.discardIsolated(issue)
        XCTAssertNotNil(vault.error)
        XCTAssertEqual(vault.pendingFolders.map(\.id), [job.id])
        queue.folderDeletions = [job]; try seed(queue); await vault.refreshPendingChanges()
        await vault.discardIsolated(try XCTUnwrap(vault.isolatedPending.first))
        XCTAssertNil(try store.load())
        XCTAssertEqual(writes, 1)
    }

    func testConflictReloadClearsTypedTagAndInvalidFieldsBeforeSave() throws {
        let item = try XCTUnwrap(vault.items.first)
        var properties = EntryProperties(item: item)
        properties.fields.append(CustomFieldDraft(name: VaultTags.fieldName))
        XCTAssertNotNil(properties.reservedNameIssue)
        var text = "Local tag"
        properties = EntryProperties(reloading: item, clearing: &text)
        XCTAssertTrue(text.isEmpty)
        XCTAssertNil(properties.reservedNameIssue)
        XCTAssertNil(properties.commitTypedTag(&text))
        XCTAssertEqual(properties.tags, item.tags)
    }
}
