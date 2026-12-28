import Foundation

/// Sanitized status only. SDK/server error payloads can contain secrets.
public enum VaultSyncIssue: Error, Equatable {
    case offline, signInRequired, failed, accountChanged
    public var message: String {
        switch self {
        case .offline: "Offline · using saved vault"
        case .signInRequired: "Sign in again to sync"
        case .failed: "Sync paused · using saved vault"
        case .accountChanged: "Account keys changed. Sign in again."
        }
    }
    public var symbol: String { self == .offline ? "wifi.slash" : "exclamationmark.arrow.trianglehead.2.clockwise.rotate.90" }
    static func classify(_ error: Error) -> Self {
        if let issue = error as? Self { return issue }
        if let http = error as? VaultHTTPError, [401, 403].contains(http.status) { return .signInRequired }
        if let url = error as? URLError,
           [.notConnectedToInternet, .networkConnectionLost, .cannotFindHost, .cannotConnectToHost, .timedOut, .dnsLookupFailed, .internationalRoamingOff, .dataNotAllowed].contains(url.code) { return .offline }
        return .failed
    }
}

struct VaultHTTPError: LocalizedError {
    let status: Int
    let updating: Bool
    var errorDescription: String? {
        if updating { return "The server rejected the update (HTTP \(status)). Sync and retry; the item may have changed." }
        return [400, 401].contains(status) ? "Sign-in was rejected. Check your email, password, and verification code." : "Server request failed (HTTP \(status))."
    }
}
