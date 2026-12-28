import Foundation

public enum ChromeFraming {
    public static let limit = 64 * 1024
    static func frame(_ payload: Data) throws -> Data {
        guard !payload.isEmpty, payload.count <= limit else { throw CocoaError(.fileReadTooLarge) }
        var size = UInt32(payload.count).littleEndian
        var data = withUnsafeBytes(of: &size) { Data($0) }
        data.append(payload)
        return data
    }
    /// Best effort only. Copies owned by Foundation or decoded values may outlive this buffer.
    static func decode<T: Decodable>(_ type: T.Type, from bytes: inout Data) throws -> T {
        defer { bytes.resetBytes(in: bytes.indices) }
        return try JSONDecoder().decode(type, from: bytes)
    }

    public static func write(_ payload: Data, to output: FileHandle) throws {
        var framed = try frame(payload)
        defer { framed.resetBytes(in: framed.indices) }
        try output.write(contentsOf: framed)
    }

    public static func read(from input: FileHandle, maxSize: Int = ChromeFraming.limit) throws -> Data {
        func exact(_ count: Int) throws -> Data {
            var result = Data(capacity: count)
            do {
                while result.count < count {
                    guard var next = try input.read(upToCount: count - result.count), !next.isEmpty else {
                        throw CocoaError(.fileReadCorruptFile)
                    }
                    result.append(next)
                    next.resetBytes(in: next.indices)
                }
                return result
            } catch {
                result.resetBytes(in: result.indices)
                throw error
            }
        }
        let header = try exact(4)
        let size = header.withUnsafeBytes { UInt32(littleEndian: $0.loadUnaligned(as: UInt32.self)) }
        guard size > 0, size <= maxSize else { throw CocoaError(.fileReadTooLarge) }
        return try exact(Int(size))
    }
}
