import Foundation
import Security

// Standard input is a private file descriptor. Do not copy its contents to argv or logs.
func unlock(_ path: String) throws {
    var bytes = try FileHandle.standardInput.readToEnd() ?? Data()
    defer { bytes.resetBytes(in: bytes.indices) }
    while bytes.last == 10 || bytes.last == 13 { bytes.removeLast() }
    var keychain: SecKeychain?
    guard !bytes.isEmpty, bytes.count <= 4096,
          SecKeychainOpen(path, &keychain) == errSecSuccess, let keychain,
          SecKeychainSetUserInteractionAllowed(false) == errSecSuccess,
          bytes.withUnsafeBytes({ SecKeychainUnlock(keychain, UInt32($0.count), $0.baseAddress, true) }) == errSecSuccess
    else { throw CocoaError(.fileReadNoPermission) }
}
do { try unlock(CommandLine.arguments[1]) }
catch { fputs("Signing keychain unlock failed.\n", stderr); exit(1) }
