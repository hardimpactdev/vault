import Foundation

/// One Touch ID approval, reused for one key and one verified client until a fixed time.
/// It names everything the approval was given for. Any difference needs a new approval.
struct SSHGrace {
    let cipherID: String
    let signer: AccessRequester.Signer
    let authorization: UUID
    let keyRevision: UUID
    let epoch: UUID
    let expiresAt: ContinuousClock.Instant

    static let lifetime: Duration = .seconds(60)
    /// How long a forwarded follow-up waits for a Cancel. It never starts with less grace than this left.
    static let veto: Duration = .seconds(5)

    /// Whole seconds, rounded up, so the last second reads 1 and not 0.
    static func seconds(_ left: Duration) -> Int { max(0, Int((left / .seconds(1)).rounded(.up))) }
    /// "0:42"
    static func clock(_ left: Duration) -> String {
        let seconds = seconds(left)
        return "\(seconds / 60):" + (seconds % 60 < 10 ? "0" : "") + "\(seconds % 60)"
    }
}

/// A signature requested during grace. It holds a host and a key name: memory only, never encoded.
struct SSHFollowUp: Identifiable {
    enum State { case waiting, signed, cancelled, denied, withdrawn }
    struct Veto {
        let signsAt: ContinuousClock.Instant
        let duration: Duration
    }
    let id = UUID()
    let request: NativeSSHAgent.Request
    let requester: AccessRequester
    let keyName: String
    /// Set for a forwarded request, which waits before it signs.
    var veto: Veto?
    var state: State

    var title: String { requester.sshTitle }
    var subtitle: String {
        let peer = requester.forwarding && state == .waiting ? nil : requester.sshPeer
        return [status, "Vault", keyName, peer].compactMap { $0 }.joined(separator: " · ")
    }
    var note: String? {
        requester.forwarding && state == .waiting ? AccessRequester.forwardingLimit : nil
    }
    private var status: String? {
        switch state {
        case .waiting: nil
        case .signed: "Signed"
        case .cancelled, .withdrawn: "Cancelled"
        case .denied: "Not signed"
        }
    }
}

/// A row of the flyout's Recent SSH list. Memory only: it is not Codable, and lock clears it.
struct SSHRecentRequest: Identifiable {
    let id = UUID()
    let date: Date
    let requester: AccessRequester
    /// Nil for an unlock, which uses no key.
    let keyName: String?
    let outcome: AccessOutcome

    var title: String { requester.sshTitle }
    var detail: String {
        [keyName ?? AccessOperation.sshUnlock.title, requester.sshPeer].compactMap { $0 }.joined(separator: " · ")
    }
}

/// What changed in the agent's grace, for the surface under the menu bar icon.
enum SSHGraceEvent {
    /// Time passed. Nothing else changed.
    case tick
    /// A Touch ID panel is about to open or has closed.
    case changed
    /// A new grace began. It replaces any earlier one.
    case started
    case waiting(SSHFollowUp)
    /// These follow-ups got their answers together. A local one arrives here without waiting first.
    case settled([SSHFollowUp])
    /// Grace ended, and with it these waiting follow-ups.
    case ended([SSHFollowUp])
    /// The vault locked or the agent stopped: show nothing.
    case locked
}

extension AccessRequester {
    static let forwardingLimit = "Remote command and destination are unavailable."

    /// Host first. The App Sandbox often hides the host; then the app, unless all Vault knows is Apple's ssh.
    var sshTitle: String {
        if forwarding { return destination.map { "Forwarded SSH via \($0)" } ?? "Forwarded SSH" }
        if let destination { return destination }
        return signer?.isAppleSSH == true && name == Self.appleSSHName ? "SSH signature" : name
    }
    /// The requesting app, or who signed the client when the title already names the app.
    var sshPeer: String? { [name, signerName].compactMap { $0 }.first { $0 != sshTitle } }
}
