import Foundation

/// Continuous time includes sleep. UI timers are for dismissal only. Approval
/// also checks the deadline synchronously, even if the main queue was busy.
@MainActor final class ConnectedAppLimits {
    typealias Instant = ContinuousClock.Instant
    struct Permit {
        let client: String
        let request: UUID
        let deadline: Instant
    }
    private struct Client {
        var pending: UUID?
        var prompts: [Instant] = []
        var denials = 0
        var blockedUntil: Instant?
    }
    private var clients = [String: Client]()
    private var global = [Instant]()
    let now: () -> Instant

    let sleepUntil: @MainActor (Instant) async throws -> Void

    init(now: @escaping () -> Instant = { .now },
         sleepUntil: @escaping @MainActor (Instant) async throws -> Void = { try await ContinuousClock().sleep(until: $0) }) {
        self.now = now
        self.sleepUntil = sleepUntil
    }

    func begin(client key: String, request: UUID) -> Permit? {
        let time = now()
        let cutoff = time - .seconds(60)
        global.removeAll { $0 <= cutoff }
        var client = clients[key] ?? Client()
        client.prompts.removeAll { $0 <= cutoff }
        guard client.pending == nil, client.prompts.count < 3, global.count < 10,
              client.blockedUntil.map({ $0 <= time }) ?? true else { return nil }
        global.append(time)
        client.prompts.append(time)
        client.pending = request
        clients[key] = client
        return Permit(client: key, request: request, deadline: time + .seconds(30))
    }

    func current(_ permit: Permit) -> Bool {
        clients[permit.client]?.pending == permit.request && now() < permit.deadline
    }

    func end(_ permit: Permit, outcome: AccessOutcome) {
        guard var client = clients[permit.client], client.pending == permit.request else { return }
        client.pending = nil
        if outcome == .allowed { client.denials = 0 }
        // Late clicks belong to an expired prompt, never to the denial cooldown.
        if outcome == .denied, now() < permit.deadline {
            client.denials += 1
            if client.denials >= 3 {
                client.blockedUntil = now() + .seconds(300)
                client.denials = 0
            }
        }
        clients[permit.client] = client
    }
}
