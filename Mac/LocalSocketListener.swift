import Foundation
import Darwin
import VaultCore

/// The streaming controller owns its handle until completion. Single-request
/// providers instead use serve(), which closes it after writing one reply.
@MainActor final class LocalSocketListener {
    private(set) var listening = false
    private var supervisor: Task<Void, Never>?
    private let acceptConnection: @Sendable (Int32) -> Int32

    private let beginActivity: MacActivityAssertion.Begin

    init(beginActivity: @escaping MacActivityAssertion.Begin = MacActivityAssertion.init(reason:),
         acceptConnection: @escaping @Sendable (Int32) -> Int32 = LocalSocketListener.acceptClient) {
        self.beginActivity = beginActivity
        self.acceptConnection = acceptConnection
    }

    // Darwin shutdown() need not wake accept() on a listening socket. Only the
    // supervisor closes the descriptor, and a quiet socket still observes stop.
    nonisolated static func acceptClient(_ fd: Int32) -> Int32 {
        var event = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        while !Task.isCancelled {
            let ready = poll(&event, 1, 500)
            if ready < 0 { return -1 }
            if ready > 0 { return Darwin.accept(fd, nil, nil) }
        }
        errno = ECANCELED
        return -1
    }

    func stop() async {
        supervisor?.cancel()
        await supervisor?.value
    }

    private var clients = 0

    func start<Peer: Sendable>(at path: String, authenticate: @escaping @Sendable (Int32) -> Peer?,
                               accept: @escaping @MainActor (FileHandle, Peer, MacActivityAssertion, @escaping () -> Void) -> Void) throws {
        guard supervisor == nil else { return }
        let initial = try VaultLocalSocket.listen(at: path)
        listening = true
        supervisor = Task.detached { [acceptConnection, beginActivity] in
            var listener = initial
            var failures = 0
            while !Task.isCancelled {
                let fd = acceptConnection(listener)
                if fd < 0 {
                    let error = errno
                    if Task.isCancelled { break }
                    failures = min(failures + 1, 6)
                    let delay = Duration.milliseconds(25 << failures)
                    if [EINTR, ECONNABORTED, EAGAIN, ENFILE, EMFILE, ENOBUFS, ENOMEM].contains(error), failures < 6 {
                        try? await Task.sleep(for: delay)
                        continue
                    }
                    await self.retireDescriptor()
                    // EBADF means there is no descriptor left to close.
                    if error != EBADF { Darwin.close(listener) }
                    listener = -1
                    while !Task.isCancelled {
                        try? await Task.sleep(for: delay)
                        guard !Task.isCancelled else { break }
                        if let rebound = try? VaultLocalSocket.listen(at: path) {
                            listener = rebound
                            await self.didBind()
                            break
                        }
                    }
                    continue
                }
                let activity = beginActivity("Handle Vault socket request")
                failures = 0
                let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
                var one: Int32 = 1
                var send = timeval(tv_sec: 1, tv_usec: 0)
                var receive = timeval(tv_sec: 120, tv_usec: 0)
                guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0,
                      setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout.size(ofValue: one))) == 0,
                      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &send, socklen_t(MemoryLayout.size(ofValue: send))) == 0,
                      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &receive, socklen_t(MemoryLayout.size(ofValue: receive))) == 0,
                      let peer = authenticate(fd) else { activity.end(); try? file.close(); continue }
                await MainActor.run {
                    guard self.clients < 8 else { activity.end(); try? file.close(); return }
                    self.clients += 1
                    accept(file, peer, activity) {
                        activity.end()
                        try? file.close()
                        self.clients -= 1
                    }
                }
            }
            await self.retireDescriptor()
            if listener >= 0 { Darwin.close(listener) }
            await self.didStop()
        }
    }

    private func retireDescriptor() { listening = false }
    private func didBind() { listening = true }
    private func didStop() { supervisor = nil }

    @MainActor struct Reply<Response: Encodable & Sendable> {
        let value: Response
        private let authorization: (() -> Bool)?
        let completed: @MainActor (Bool) -> Void

        init(value: Response, requiring vault: VaultSession? = nil, itemID: String? = nil, thumbnail: Bool = false,
             completed: @escaping @MainActor (Bool) -> Void) {
            self.value = value
            self.completed = completed
            authorization = vault.map { session in
                let generation = session.authorizationGeneration, revision = session.accessRevision
                let token = itemID.flatMap { session.itemRevisions[$0] }
                return {
                    guard session.authorizationGeneration == generation else { return false }
                    if let itemID {
                        guard let token, session.itemRevisions[itemID] == token else { return false }
                    } else if revision != session.accessRevision { return false }
                    return thumbnail ? session.checkExternalStatus() : session.canReleaseCredentials()
                }
            }
        }

        func write(to file: FileHandle) async throws {
            if let authorization {
                // No actor hop between the final check and the protected write.
                try VaultLocalSocket.write(value, to: file, authorized: authorization)
            } else {
                try await Task.detached { [value] in try VaultLocalSocket.write(value, to: file) }.value
            }
        }
    }

    func serve<Request: Decodable & Sendable, Response: Encodable & Sendable>(
        at path: String, extensionName: String, limit: Int = ChromeFraming.limit,
        handle: @escaping @MainActor (Request) async -> Reply<Response>
    ) throws {
        let bundle = Bundle.main.bundleURL.appendingPathComponent("Contents/PlugIns/\(extensionName).appex")
        try start(at: path, authenticate: { fd -> URL? in
            VaultLocalSocket.trustedBundledPeer(fd, bundle: bundle) ? bundle : nil
        }) { file, _, _, close in
            Task {
                defer { close() }
                guard let request = try? await Task.detached(operation: {
                    try VaultLocalSocket.read(Request.self, from: file, limit: limit)
                }).value else { return }
                let reply = await handle(request)
                do {
                    try await reply.write(to: file)
                    reply.completed(true)
                } catch { reply.completed(false) }
            }
        }
    }
}
