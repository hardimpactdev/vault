import Foundation
import ImageIO
import UniformTypeIdentifiers

/// No keys, seeds, credentials, or browser account hints are persisted here.
/// iOS owns a short native-memory session; macOS injects its existing app session.
@MainActor public final class SafariCredentialBroker {
    private struct Offer {
        let scope: String, origin: String, document: String, mode: String
        let ids: Set<String>
        let revisions: [String: UUID]
        let until: Date
        var receipt = false
        func matches(_ r: SafariFillRequest, now: Date) -> Bool {
            scope == r.scope && origin == r.origin && document == r.document && mode == r.mode && now < until
        }
    }
    private struct Recent {
        let origin: String, itemID: String, until: Date
        let revision: UUID?
        var nextPassword: Bool
    }
    /// The username the user submitted on a login's first step (security-review/70). It lives
    /// only here, for one profile, tab and exact origin.
    private struct Step1User { let origin: String, username: String, until: Date }
    private var step1Users: [String: Step1User] = [:]
    private struct PasswordProposal {
        let scope: String, origin: String, account: String, password: String, until: Date
        let username: String
        var authorization: UUID
        var document: String?
        var revisions: [String: UUID] = [:]
        var saving = false
        func matches(_ r: SafariFillRequest, account current: String, now: Date) -> Bool {
            scope == r.scope && origin == r.origin && account == current && now < until
        }
    }
    private var passwords: [String: PasswordProposal] = [:]
    private var passwordExpiry: Task<Void, Never>?
    private var wasUnlocked = false
    private var account: String { [vault.cache?.server ?? "", vault.cache?.email ?? "", vault.cache?.encryptedKey ?? ""].joined(separator: "\n") }
    private var offers: [String: Offer] = [:]
    private var recent: [String: Recent] = [:]
    private var offerRevision: UUID?
    private var vault: VaultSession
    private let ownsSession: Bool
    private var epoch = SafariSessionRevocation.epoch
    private var sessionUntil = Date.distantPast
    private var profile: String?
    private var unlocking = false
    /// Completes the Touch ID prompt "Vault is trying to …".
    public var unlockReason = "Unlock Vault"
    /// Unlocks for Safari. A test seam; production asks the session with Touch ID.
    var unlockSession: @MainActor (VaultSession, String, VaultUnlockRequest?) async -> Bool = {
        await $0.unlock(reason: $1, request: $2)
    }
    /// Called after each unlock this broker starts, with whether it unlocked.
    public var unlockFinished: (@MainActor (Bool) -> Void)?
    private var expiryTask: Task<Void, Never>?
    private var generation = UUID()
    private var provisional = false
    /// The desktop session's unlock that this broker started, while nothing has used it.
    /// Cancel, expiry and lock revoke it; a fill, generated password or save keeps it.
    /// Another flow's unlocked session is never owned here, so it is never locked here.
    private var unlockRequest: VaultUnlockRequest?

    /// The broker's own session (Safari on iPhone and iPad) reads logins only.
    /// The iOS AutoFill extension keeps its logins-only `.autoFill` scope.
    static let sessionScope: VaultReadScope = .browser

    public init(vault: VaultSession? = nil) {
        self.vault = vault ?? VaultSession(updatesAutoFillIndex: false, readScope: Self.sessionScope)
        ownsSession = vault == nil
    }
    public func invalidate() {
        generation = UUID(); offers.removeAll(); recent.removeAll(); expiryTask?.cancel()
        passwords.removeAll(); passwordExpiry?.cancel(); passwordExpiry = nil
        step1Users.removeAll()
        provisional = false
        if let owner = unlockRequest {
            unlockRequest = nil
            // Safari retains its separate provisional-session policy.
            if vault.ownsUnlockedSession(owner) { vault.lock() }
            else { vault.stopObservingLock(for: owner) }
        }
        if ownsSession { vault.lock() }
    }
    /// The unlock was used: keep it, and stop treating it as provisional.
    private func keepUnlock() {
        guard let owner = unlockRequest else { return }
        unlockRequest = nil; provisional = false; expiryTask?.cancel()
        vault.stopObservingLock(for: owner)
    }
    private func expire(after seconds: Int) {
        expiryTask?.cancel()
        expiryTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(seconds))
            guard !Task.isCancelled else { return }
            self?.invalidate()
        }
    }
    private func adoptSnapshot() {
        guard offerRevision != vault.authorizationGeneration else { return }
        offers.removeAll(); recent.removeAll(); passwords.removeAll()
        // The first unlock keeps what was typed while locked. A lock since then does not.
        if wasUnlocked { step1Users.removeAll() }
        offerRevision = vault.authorizationGeneration
    }

    public func handle(_ r: SafariFillRequest, now: Date = .now) async -> SafariFillResponse {
        let available = vault.checkExternalStatus()
        adoptSnapshot()
        func reply(_ status: String, _ message: String? = nil) -> SafariFillResponse {
            SafariFillResponse(id: r.id, status: status, message: message)
        }
        guard r.isValid else { return reply("error", "Invalid Safari request.") }
        if r.action == "ping" { return reply("ready") }
        if epoch != SafariSessionRevocation.epoch || (ownsSession && ((vault.isUnlocked && now >= sessionUntil) || (profile != nil && profile != r.profile))) {
            invalidate(); epoch = SafariSessionRevocation.epoch
        }
        if !vault.isUnlocked {
            if let owner = unlockRequest { unlockRequest = nil; provisional = false; vault.stopObservingLock(for: owner) }
            offers.removeAll(); recent.removeAll()
            if wasUnlocked { passwords.removeAll(); step1Users.removeAll() }
        }
        wasUnlocked = vault.isUnlocked
        passwords = passwords.filter { now < $0.value.until && $0.value.account == account }
        // Another origin in this tab ends the sign-in, as expiry does.
        step1Users = step1Users.filter { now < $0.value.until && ($0.key != r.scope || $0.value.origin == r.origin) }
        if r.action == "remember-username" { return reply(rememberUsername(r, now: now)) }
        if r.action == "stage-save" {
            guard let password = r.password, let username = r.username, vault.cache != nil,
                  !passwords.values.contains(where: { $0.scope == r.scope && $0.saving }) else { return reply("error", "Finish the current save first.") }
            passwords = passwords.filter { $0.value.scope != r.scope }
            guard passwords.count < 16 else { return reply("error", "Too many pending saves.") }
            let token = UUID().uuidString
            passwords[token] = PasswordProposal(scope: r.scope, origin: r.origin!, account: account,
                password: password, until: now.addingTimeInterval(120), username: username, authorization: vault.authorizationGeneration)
            // The timer removes secrets even if Safari never sends another message.
            if passwordExpiry == nil {
                passwordExpiry = Task { [weak self] in
                    while !Task.isCancelled {
                        try? await Task.sleep(for: .seconds(5))
                        guard !Task.isCancelled, let self else { return }
                        self.passwords = self.passwords.filter { Date.now < $0.value.until }
                        if self.passwords.isEmpty { self.passwordExpiry = nil; return }
                    }
                }
            }
            var result = reply("staged"); result.token = token; return result
        }
        if r.action == "discard-save" {
            if let token = r.token, passwords[token]?.matches(r, account: account, now: now) == true,
               passwords[token]?.saving == false { passwords.removeValue(forKey: token) }
            return reply("cancelled")
        }
        offers = offers.filter { now < $0.value.until }
        recent = recent.filter { now < $0.value.until }
        if r.action == "status" { return reply(available ? "unlocked" : "locked") }
        if r.action == "cancel" {
            if let token = r.token, offers[token]?.matches(r, now: now) == true { offers.removeValue(forKey: token) }
            if provisional && (ownsSession || unlockRequest != nil) && offers.isEmpty && passwords.isEmpty { invalidate() }
            return reply("cancelled")
        }
        if !vault.isUnlocked && ["list", "review-save"].contains(r.action) && r.allowUnlock {
            guard !unlocking else { return reply("locked", "Finish the current unlock first.") }
            if ownsSession { vault = VaultSession(updatesAutoFillIndex: false, readScope: Self.sessionScope) }
            guard vault.biometricEnabled else {
                return reply("locked", ownsSession ? "Open Vault and enable biometric unlock first."
                    : "Unlock Vault in its window, then try again. Touch ID from Safari needs biometric unlock in Vault's settings.")
            }
            unlocking = true
            let operation = generation, unlockEpoch = SafariSessionRevocation.epoch
            // The desktop session is shared: this request owns only the unlock it starts.
            let owner = ownsSession ? nil : VaultUnlockRequest()
            if let owner { vault.observeLock(for: owner) }
            _ = await unlockSession(vault, unlockReason, owner)
            unlocking = false
            unlockFinished?(vault.isUnlocked)
            if let owner {
                if vault.ownsUnlockedSession(owner) {
                    unlockRequest = owner; provisional = true; expire(after: 60)
                } else { vault.stopObservingLock(for: owner) }
            }
            guard operation == generation, !ownsSession || unlockEpoch == SafariSessionRevocation.epoch else {
                invalidate(); return reply("locked")
            }
            if ownsSession && vault.isUnlocked {
                epoch = unlockEpoch; profile = r.profile; sessionUntil = now.addingTimeInterval(300)
                provisional = true; sessionUntil = now.addingTimeInterval(60)
                expire(after: 60)
            }
            if !ownsSession, vault.isUnlocked {
                guard await vault.awaitInitialSyncIfNeeded(), operation == generation else {
                    if operation == generation { invalidate() }
                    return reply("locked")
                }
            }
            // Staging is allowed while locked. Only the request that unlocked
            // for its first review can carry an unreviewed password across it.
            if vault.isUnlocked, r.action == "review-save", let token = r.token,
               var staged = passwords[token], staged.document == nil, staged.matches(r, account: account, now: now) {
                adoptSnapshot()
                staged.authorization = vault.authorizationGeneration
                passwords[token] = staged
            }
        }
        guard vault.isUnlocked else { return reply("locked", vault.error) }
        // A shared desktop session can adopt another snapshot between steps.
        // An independent provider can still hold the old one in memory.
        adoptSnapshot()
        wasUnlocked = true
        guard (r.action == "icon" ? vault.checkExternalStatus() : vault.canReleaseCredentials()) else {
            invalidate()
            return reply("locked")
        }
        if ["review-save", "save"].contains(r.action) {
            return await passwordRequest(r, now: now)
        }
        if r.action == "generate" {
            guard r.mode == "new-password", let token = r.token, let offer = offers.removeValue(forKey: token),
                  !offer.receipt, offer.matches(r, now: now) else { return reply("error", "Focus the new password field again.") }
            do {
                var result = reply("generated")
                result.credential = .init(mode: "new-password", password: try vault.generatePassword(length: 24, symbols: true))
                if ownsSession { provisional = false; sessionUntil = now.addingTimeInterval(300); expire(after: 300) }
                keepUnlock()
                return result
            } catch { return reply("error", "Password generation failed. Try again.") }
        }
        let items = vault.items.filter {
            $0.isLogin && $0.deletedAt == nil && $0.canViewSecrets && !$0.requiresMasterPassword &&
            (r.mode == "code" ? !($0.totp ?? "").isEmpty : ($0.username != nil && $0.password != nil)) &&
            DomainMatcher.matches($0, services: [r.url])
        }
        if r.action == "list" {
            let preferred = recent[r.scope].flatMap { $0.origin == r.origin ? $0.itemID : nil }
            let groups = LoginMatchGroups(items: items, services: [r.url], preferredID: preferred)
            // Exact-host matches only, as in Chrome (note 12). A login that only shares the
            // registrable domain stays in the app's chooser, where it is marked as related.
            let step = r.field == "password" && r.showAll != true
                ? InlineLoginSearch.matching(groups.exact, username: step1Username(r, in: items)) : groups.exact
            let narrowed = step.count < groups.exact.count
            let matches = switch r.mode {
            case "login": InlineLoginSearch.filter(step, query: r.query)
            case "new-password": [VaultItem]()
            default: Array(groups.exact.prefix(40))
            }
            guard offers.count < 80 else { return reply("error", "Close another Vault picker and try again.") }
            guard let suggestions = try? InlineLoginSearch.rows(matches, { item in
                SafariFillResponse.Suggestion(id: item.id, name: InlineLoginSearch.label(item.name, characters: 80),
                    username: InlineLoginSearch.label(item.username ?? "", characters: 128),
                    related: false, recent: item.id == preferred)
            }) else { return reply("error", "Vault could not list these logins.") }
            let token = UUID().uuidString
            offers[token] = Offer(scope: r.scope, origin: r.origin!, document: r.document, mode: r.mode,
                                  ids: Set(suggestions.map(\.id)), revisions: vault.itemRevisions, until: now.addingTimeInterval(60))
            var result = reply("suggestions"); result.token = token
            result.suggestions = suggestions
            if r.mode == "login" { result.totalCount = narrowed ? groups.exact.count : matches.count }
            if r.field == "password" { result.narrowed = narrowed }
            return result
        }
        if r.action == "commit" {
            guard let token = r.token, let offer = offers.removeValue(forKey: token), offer.receipt,
                  offer.matches(r, now: now), let id = offer.ids.first, vault.stillReviewed(id, in: offer.revisions),
                  items.contains(where: { $0.id == id }),
                  r.mode == "code" ? r.stage == "code" : ["username", "password"].contains(r.stage ?? "") else { return reply("error") }
            if r.mode == "code" { recent.removeValue(forKey: r.scope) }
            else {
                step1Users.removeValue(forKey: r.scope) // The pick replaces a typed username.
                recent[r.scope] = Recent(origin: r.origin!, itemID: id, until: now.addingTimeInterval(300), revision: vault.itemRevisions[id], nextPassword: r.stage == "username")
            }
            if ownsSession && provisional {
                provisional = false; sessionUntil = now.addingTimeInterval(300); expire(after: 300)
            }
            keepUnlock()
            return reply("committed")
        }
        if r.action == "icon" {
            guard let token = r.token, let offer = offers[token], !offer.receipt,
                  offer.matches(r, now: now), let id = r.itemID, offer.ids.contains(id), vault.stillReviewed(id, in: offer.revisions),
                  let item = items.first(where: { $0.id == id }), let server = vault.cache?.server,
                  let host = WebsiteIconDomain.host(for: item), let api = try? VaultAPI(server: server) else { return reply("none") }
            defer { api.close() }
            let operation = generation
            guard let data = try? await api.websiteIcon(host: host), operation == generation,
                  offerRevision == vault.authorizationGeneration, vault.stillReviewed(id, in: offer.revisions), vault.checkExternalStatus(),
                  offers[token]?.matches(r, now: .now) == true,
                  let source = CGImageSourceCreateWithData(data as CFData, nil),
                  let image = CGImageSourceCreateThumbnailAtIndex(source, 0, [
                    kCGImageSourceCreateThumbnailFromImageAlways: true, kCGImageSourceCreateThumbnailWithTransform: true,
                    kCGImageSourceThumbnailMaxPixelSize: 40] as CFDictionary) else { return reply("none") }
            let png = NSMutableData()
            guard let destination = CGImageDestinationCreateWithData(png, UTType.png.identifier as CFString, 1, nil) else { return reply("none") }
            CGImageDestinationAddImage(destination, image, nil)
            guard CGImageDestinationFinalize(destination), png.length <= 12_000 else { return reply("none") }
            var result = reply("icon"); result.itemID = id; result.iconData = (png as Data).base64EncodedString(); return result
        }
        let selected: VaultItem?
        if r.action == "select" {
            guard let token = r.token, let offer = offers.removeValue(forKey: token), !offer.receipt,
                  offer.matches(r, now: now), let id = r.itemID, offer.ids.contains(id), vault.stillReviewed(id, in: offer.revisions) else { return reply("error", "Focus the field again.") }
            selected = items.first { $0.id == id }
        } else if r.action == "continue" {
            let hint = recent[r.scope].flatMap { $0.origin == r.origin && $0.revision == vault.itemRevisions[$0.itemID] ? $0 : nil }
            if r.mode == "code" {
                guard let hint, !hint.nextPassword else { return reply("none") }
                selected = items.first { $0.id == hint.itemID }
            } else if r.mode == "login" {
                // A typed username and a pick replace each other, so only one is present.
                let typed = step1Users[r.scope]?.username
                selected = InlineLoginSearch.automaticPassword(in: vault.items, service: r.url,
                    itemID: hint?.nextPassword == true ? hint?.itemID : nil, username: typed)
            } else { return reply("none") }
        } else { return reply("error") }
        guard let item = selected else { return reply("none") }
        var credential = SafariFillResponse.Credential(mode: r.mode)
        if r.mode == "code" {
            guard let value = try? vault.verificationCode(itemID: item.id, at: now), value.period > 0 else { return reply("error", "This code could not be generated.") }
            credential.code = value.code
            credential.expiresAt = (floor(now.timeIntervalSince1970 / Double(value.period)) + 1) * Double(value.period) * 1000
        } else { credential.username = item.username; credential.password = item.password }
        guard vault.canReleaseCredentials() else {
            invalidate()
            return reply("locked")
        }
        let token = UUID().uuidString
        offers[token] = Offer(scope: r.scope, origin: r.origin!, document: r.document, mode: r.mode,
                              ids: [item.id], revisions: vault.itemRevisions, until: now.addingTimeInterval(30), receipt: true)
        var result = reply("ok"); result.token = token; result.itemID = item.id; result.credential = credential
        return result
    }
    /// Allowed while locked, like `stage-save`: it stores the user's own text and reads nothing.
    private func rememberUsername(_ r: SafariFillRequest, now: Date) -> String {
        let username = (r.username ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !username.isEmpty, let origin = r.origin, let time = r.time else {
            step1Users.removeValue(forKey: r.scope)
            return "forgotten"
        }
        // The five minutes began with the user's submission. Queuing, or starting this app for
        // the request, does not extend them.
        let until = min(Date(timeIntervalSince1970: time / 1000), now).addingTimeInterval(300)
        guard now < until else { return "expired" }
        // The typed account replaces an earlier pick; its password must not follow.
        recent.removeValue(forKey: r.scope)
        step1Users[r.scope] = Step1User(origin: origin, username: username, until: until)
        // Clears it even if Safari never sends another message.
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(until.timeIntervalSince(now) + 1))
            guard let self else { return }
            self.step1Users = self.step1Users.filter { Date.now < $0.value.until }
        }
        return "remembered"
    }
    /// The active step 1 of this tab and origin: the submitted username, or Vault's pick.
    private func step1Username(_ r: SafariFillRequest, in items: [VaultItem]) -> String? {
        if let typed = step1Users[r.scope] { return typed.username }
        guard let pick = recent[r.scope], pick.origin == r.origin, pick.nextPassword else { return nil }
        return items.first { $0.id == pick.itemID }?.username
    }
    private func passwordRequest(_ r: SafariFillRequest, now: Date) async -> SafariFillResponse {
        func reply(_ status: String, _ message: String? = nil) -> SafariFillResponse {
            SafariFillResponse(id: r.id, status: status, message: message)
        }
        guard r.mode == "save", let token = r.token, var proposal = passwords[token],
              proposal.matches(r, account: account, now: now), !proposal.saving else {
            return reply("expired", "This save expired. Return to the password field and try again.")
        }
        guard proposal.authorization == vault.authorizationGeneration, vault.canReleaseCredentials() else {
            passwords.removeValue(forKey: token)
            return reply("expired", "Vault changed. Review this save again.")
        }
        guard !vault.passwordSaveNeedsReview else {
            passwords.removeValue(forKey: token)
            return reply("expired", "The previous save could not be confirmed. Sync Vault and check the login before saving again.")
        }
        let candidates = vault.items.filter {
            PasswordSave.eligible($0) &&
            DomainMatcher.matches($0, services: [proposal.origin], exactHostOnly: true) &&
            (proposal.username.isEmpty || ExactUTF8.equal($0.username ?? "", proposal.username))
        }
        if r.action == "review-save" {
            if !proposal.username.isEmpty && candidates.contains(where: { ExactPassword.equal($0.password, proposal.password) }) {
                passwords.removeValue(forKey: token); return reply("unchanged")
            }
            proposal.document = r.document
            proposal.revisions.removeAll()
            for item in candidates.prefix(40) {
                guard item.cipherRevision?.isEmpty == false, let revision = vault.itemRevisions[item.id], proposal.revisions[item.id] == nil else {
                    passwords.removeValue(forKey: token)
                    return reply("expired", "Sync Vault and review this save again.")
                }
                proposal.revisions[item.id] = revision
            }
            passwords[token] = proposal
            var result = reply("save-review"); result.token = token; result.website = proposal.origin
            result.username = proposal.username; result.canCreate = candidates.isEmpty
            result.suggestions = candidates.prefix(40).map {
                .init(id: $0.id, name: String($0.name.prefix(80)), username: String(($0.username ?? "").prefix(128)), related: false, recent: false)
            }
            return result
        }
        guard proposal.document == r.document else { return reply("error", "Review this save again.") }
        let username: String
        let choice: PasswordSaveChoice
        if let id = r.itemID {
            guard let revision = proposal.revisions[id] else { return reply("error", "Review this account again.") }
            guard let item = candidates.first(where: { $0.id == id }), vault.itemRevisions[id] == revision else {
                passwords.removeValue(forKey: token)
                return reply("expired", "This login changed. Review it again.")
            }
            choice = PasswordSaveChoice(accessRevision: vault.accessRevision, item: item)
            username = item.username ?? ""
        } else {
            guard proposal.revisions.isEmpty, candidates.isEmpty else { return reply("error", "Choose the account to update.") }
            choice = PasswordSaveChoice(accessRevision: vault.accessRevision)
            username = proposal.username.isEmpty ? (r.username ?? "") : proposal.username
            guard !username.isEmpty else { return reply("error", "Enter the username for this login.") }
        }
        // Reentrant/replayed confirmations cannot start a second server write.
        proposal.saving = true; passwords[token] = proposal
        let operation = generation
        let saved = await vault.savePassword(.init(service: proposal.origin, username: username, password: proposal.password), choice: choice)
        guard operation == generation, vault.isUnlocked, proposal.account == account else { passwords.removeAll(); return reply("locked") }
        if saved {
            passwords.removeValue(forKey: token)
            if ownsSession { provisional = false; sessionUntil = now.addingTimeInterval(300); expire(after: 300) }
            keepUnlock()
            return reply("saved", vault.error)
        }
        // A server-side revision conflict can leave the local snapshot unchanged.
        // Never allow a failed confirmation to be replayed against a later sync.
        passwords.removeValue(forKey: token)
        return reply("expired", vault.error ?? "Vault changed. Review this save again.")
    }

}
