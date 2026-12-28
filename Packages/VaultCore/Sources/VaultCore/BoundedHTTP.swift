import Foundation

/// In-memory chunked transport. Size limits apply as data arrives, before decode.
final class BoundedHTTP: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let limit: Int
    private let lock = NSLock()
    private var buffer = Data()
    private var response: URLResponse?
    private var continuation: CheckedContinuation<(Data, URLResponse), Error>?
    private var task: URLSessionDataTask?
    private var cancelled = false
    private var failure: Error?
    private let upload: Data?
    private let progress: (@Sendable (Double) -> Void)?
    private let preserveUnauthorized: Bool
    private let receivedStatus: (@Sendable (Int) -> Void)?

    /// `upload` sends a request body; the response body keeps the same limit.
    init(limit: Int, upload: Data? = nil, progress: (@Sendable (Double) -> Void)? = nil,
         preserveUnauthorized: Bool = false, receivedStatus: (@Sendable (Int) -> Void)? = nil) {
        self.limit = limit; self.upload = upload; self.progress = progress
        self.preserveUnauthorized = preserveUnauthorized; self.receivedStatus = receivedStatus
    }

    func data(for request: URLRequest, configuration: URLSessionConfiguration) async throws -> (Data, URLResponse) {
        let session = URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                lock.lock()
                if cancelled { lock.unlock(); continuation.resume(throwing: CancellationError()); return }
                self.continuation = continuation
                let task: URLSessionDataTask = upload.map { session.uploadTask(with: request, from: $0) as URLSessionDataTask } ?? session.dataTask(with: request)
                self.task = task
                lock.unlock()
                task.resume()
            }
        } onCancel: {
            self.lock.lock(); self.cancelled = true; let task = self.task; self.lock.unlock()
            task?.cancel()
        }
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void) {
        self.response = response
        if let http = response as? HTTPURLResponse { receivedStatus?(http.statusCode) }
        if response.expectedContentLength > limit {
            failure = VaultError.message("The server response is too large.")
            completionHandler(.cancel)
        } else { completionHandler(.allow) }
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard failure == nil else { return }
        guard data.count <= limit - buffer.count else {
            failure = VaultError.message("The server response is too large.")
            dataTask.cancel(); return
        }
        buffer.append(data)
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock(); let continuation = self.continuation; self.continuation = nil; self.task = nil; lock.unlock()
        // Refresh rejection is definitive at the headers. Never pass a partial
        // body to a caller that needs the body to classify the response (400).
        if preserveUnauthorized, let http = response as? HTTPURLResponse, http.statusCode == 401 {
            continuation?.resume(returning: (Data(), http))
        } else if let failure = failure ?? error { continuation?.resume(throwing: failure) }
        else if let response { continuation?.resume(returning: (buffer, response)) }
        else { continuation?.resume(throwing: URLError(.badServerResponse)) }
        buffer = Data()
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didSendBodyData bytesSent: Int64,
                    totalBytesSent: Int64, totalBytesExpectedToSend: Int64) {
        guard let progress, totalBytesExpectedToSend > 0 else { return }
        progress(min(1, Double(totalBytesSent) / Double(totalBytesExpectedToSend)))
    }
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping @Sendable (URLRequest?) -> Void) { completionHandler(nil) }
    func cancel() {
        lock.lock(); cancelled = true; let task = task; lock.unlock()
        task?.cancel()
    }
}
