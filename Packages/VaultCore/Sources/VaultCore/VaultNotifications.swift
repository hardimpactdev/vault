import Foundation
import notify

/// Cross-process wakeup only. Never trust a notification without checking the
/// durable account marker in the App Group.
final class VaultRevocationObserver {
    private static let name = "com.nckrtl.vault.session-revoked"
    private var token: Int32 = -1
    init(_ check: @escaping @MainActor @Sendable () -> Void) {
        _ = notify_register_dispatch(Self.name, &token, .main) { _ in
            MainActor.assumeIsolated { check() }
        }
    }
    static func post() { notify_post(name) }
    deinit { if token >= 0 { notify_cancel(token) } }
}

/// Type 11 revokes the session. Other updates are hints. All vault reads and crypto use
/// VaultAPI and the official SDK. No notification payload or bearer token is logged.
enum VaultNotification: Equatable, Sendable { case refresh, logout }

@MainActor protocol VaultNotificationConnection: AnyObject {
    func run(server: String, token: String, receive: @escaping @MainActor (VaultNotification) async -> Void) async throws
    func close()
}

@MainActor final class VaultNotifications: NSObject, VaultNotificationConnection, URLSessionTaskDelegate {
    private var session: URLSession?
    private var socket: URLSessionWebSocketTask?

    static func request(server: String, token: String) throws -> URLRequest {
        guard var url = URLComponents(string: server.trimmingCharacters(in: .whitespacesAndNewlines)),
              url.scheme == "https", url.host?.isEmpty == false, url.user == nil, url.password == nil,
              url.query == nil, url.fragment == nil, !token.isEmpty else { throw WireError.invalid }
        url.scheme = "wss"
        url.path = url.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        url.path = "/" + (url.path.isEmpty ? "" : url.path + "/") + "notifications/hub"
        guard let endpoint = url.url else { throw WireError.invalid }
        var request = URLRequest(url: endpoint)
        request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
        return request
    }

    func run(server: String, token: String, receive: @escaping @MainActor (VaultNotification) async -> Void) async throws {
        let request = try Self.request(server: server, token: token)
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil; config.httpCookieStorage = nil; config.urlCredentialStorage = nil
        config.timeoutIntervalForRequest = 20
        let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
        let socket = session.webSocketTask(with: request)
        socket.maximumMessageSize = NotificationWire.limit
        self.session = session; self.socket = socket
        socket.resume()
        defer { close() }
        try await withTaskCancellationHandler {
            var wire = NotificationWire()
            var lastMessage = ContinuousClock.now
            let started = lastMessage
            var lastPing = started
            // A half-open socket or a server that never completes the handshake
            // must not prevent reconnects. Native WebSocket ping/pong is automatic.
            let watchdog = Task { @MainActor in
                defer { if !Task.isCancelled { socket.cancel(with: .goingAway, reason: nil) } }
                while !Task.isCancelled {
                    try await Task.sleep(for: .seconds(5))
                    let now = ContinuousClock.now
                    if (!wire.ready && now - started > .seconds(10)) || now - lastMessage > .seconds(45) {
                        socket.cancel(with: .goingAway, reason: nil); return
                    }
                    if wire.ready && now - lastPing >= .seconds(15) {
                        try await socket.send(.data(Data([2, 0x91, 6]))); lastPing = now
                    }
                }
            }
            defer { watchdog.cancel() }
            try await socket.send(.string("{\"protocol\":\"messagepack\",\"version\":1}\u{1e}"))
            while !Task.isCancelled {
                let message = try await socket.receive()
                try Task.checkCancellation()
                let bytes: Data
                switch message {
                case .data(let data): bytes = data
                case .string(let text): bytes = Data(text.utf8)
                @unknown default: throw WireError.invalid
                }
                let wasReady = wire.ready
                let events = try wire.consume(bytes)
                lastMessage = .now
                // Fetch once after every successful connection to cover a missed
                // event between the last HTTPS sync and socket registration.
                if !wasReady && wire.ready { await receive(.refresh) }
                for event in events { await receive(event) }
            }
        } onCancel: {
            socket.cancel(with: .goingAway, reason: nil)
            session.invalidateAndCancel()
        }
    }

    func close() {
        socket?.cancel(with: .goingAway, reason: nil); socket = nil
        session?.invalidateAndCancel(); session = nil
    }

    nonisolated func urlSession(_ session: URLSession, task: URLSessionTask,
                               willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                               completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil) // Never forward the bearer token to another endpoint.
    }
}

private enum WireError: Error { case invalid }

/// The small read-only subset of SignalR MessagePack used by Vaultwarden.
/// Length, depth, collection sizes and total nodes are bounded before allocation.
/// Unknown payload fields are consumed and discarded; they never become vault data.
struct NotificationWire {
    static let limit = 65_536
    private(set) var ready = false
    private var buffer = Data()

    mutating func consume(_ bytes: Data) throws -> [VaultNotification] {
        guard bytes.count <= Self.limit, buffer.count + bytes.count <= Self.limit * 2 else { throw WireError.invalid }
        buffer.append(bytes)
        if !ready {
            guard let separator = buffer.firstIndex(of: 0x1e) else {
                guard buffer.count <= 1_024 else { throw WireError.invalid }; return []
            }
            guard separator - buffer.startIndex <= 1_024,
                  let response = try JSONSerialization.jsonObject(with: buffer[..<separator]) as? [String: Any],
                  response.isEmpty else { throw WireError.invalid }
            buffer = Data(buffer[buffer.index(after: separator)...]); ready = true
        }
        var result: [VaultNotification] = []
        while !buffer.isEmpty {
            let bytes = Array(buffer.prefix(5))
            var length = 0, prefix = 0, complete = false
            for (index, byte) in bytes.enumerated() {
                length |= Int(byte & 0x7f) << (index * 7); prefix += 1
                if byte & 0x80 == 0 { complete = true; break }
            }
            guard length <= Self.limit else { throw WireError.invalid }
            if !complete { guard prefix < 5 else { throw WireError.invalid }; break }
            guard length > 0 else { throw WireError.invalid }
            if buffer.count < prefix + length { break }
            var reader = MessagePackHint(bytes: Array(buffer.dropFirst(prefix).prefix(length)))
            let value = try reader.read()
            guard reader.offset == length, case .array(let envelope) = value, let first = envelope.first,
                  case .integer(let kind) = first else { throw WireError.invalid }
            if kind == 7 { throw WireError.invalid } // SignalR close -> reconnect.
            if kind == 1 {
                guard envelope.count >= 5, case .string("ReceiveMessage") = envelope[3],
                      case .array(let args) = envelope[4], args.count == 1,
                      case .map(let message) = args[0], case .integer(let type) = message["Type"] else { throw WireError.invalid }
                if type == 11 { result.append(.logout) }
                else if (0...10).contains(type) || (17...19).contains(type) { result.append(.refresh) }
            }
            buffer = Data(buffer.dropFirst(prefix + length))
        }
        return result
    }
}

private struct MessagePackHint {
    indirect enum Value {
        case integer(Int), string(String), array([Value]), map([String: Value]), other
    }
    let bytes: [UInt8]
    var offset = 0
    private var nodes = 0
    init(bytes: [UInt8]) { self.bytes = bytes }
    mutating func number(_ count: Int) throws -> Int {
        guard count <= bytes.count - offset else { throw WireError.invalid }
        var value: UInt64 = 0
        for _ in 0..<count { value = (value << 8) | UInt64(bytes[offset]); offset += 1 }
        guard value <= UInt64(Int.max) else { throw WireError.invalid }
        return Int(value)
    }
    mutating func skip(_ count: Int) throws -> Value {
        guard count >= 0, count <= bytes.count - offset else { throw WireError.invalid }
        offset += count; return .other
    }
    mutating func string(_ count: Int) throws -> Value {
        let start = offset; _ = try skip(count)
        guard let string = String(bytes: bytes[start..<offset], encoding: .utf8) else { throw WireError.invalid }
        return .string(string)
    }
    mutating func list(_ count: Int, depth: Int, map: Bool = false) throws -> Value {
        guard count <= 1_024, count <= bytes.count - offset else { throw WireError.invalid }
        if map {
            var values: [String: Value] = [:]
            for _ in 0..<count {
                guard case .string(let key) = try read(depth: depth + 1), values[key] == nil else { throw WireError.invalid }
                values[key] = try read(depth: depth + 1)
            }
            return .map(values)
        }
        var values: [Value] = []
        for _ in 0..<count { values.append(try read(depth: depth + 1)) }
        return .array(values)
    }
    mutating func read(depth: Int = 0) throws -> Value {
        nodes += 1
        guard depth <= 16, nodes <= 4_096 else { throw WireError.invalid }
        let tag = try number(1)
        switch tag {
        case 0...0x7f: return .integer(tag)
        case 0x80...0x8f: return try list(tag & 15, depth: depth, map: true)
        case 0x90...0x9f: return try list(tag & 15, depth: depth)
        case 0xa0...0xbf: return try string(tag & 31)
        case 0xcc...0xcf: return .integer(try number(1 << (tag - 0xcc)))
        case 0xd0...0xd3:
            let width = 1 << (tag - 0xd0)
            guard offset < bytes.count else { throw WireError.invalid }
            if bytes[offset] & 0x80 != 0 { return try skip(width) }
            return .integer(try number(width))
        case 0xd9...0xdb: return try string(number(1 << (tag - 0xd9)))
        case 0xdc...0xdd: return try list(number(2 << (tag - 0xdc)), depth: depth)
        case 0xde...0xdf: return try list(number(2 << (tag - 0xde)), depth: depth, map: true)
        case 0xc4...0xc6: return try skip(number(1 << (tag - 0xc4)))
        case 0xc7...0xc9:
            let length = try number(1 << (tag - 0xc7))
            guard length < NotificationWire.limit else { throw WireError.invalid }
            return try skip(length + 1)
        case 0xd4...0xd8: return try skip((1 << (tag - 0xd4)) + 1)
        case 0xca: return try skip(4)
        case 0xcb: return try skip(8)
        case 0xc0, 0xc2, 0xc3, 0xe0...0xff: return .other
        default: throw WireError.invalid
        }
    }
}
