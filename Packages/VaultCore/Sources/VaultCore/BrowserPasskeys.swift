// Only the macOS SDK slice has the web client-data binding.
#if os(macOS)
import Foundation
import BitwardenSdk

// Wire encoding only. The official SDK constructs clientDataJSON, hashes it,
// validates the RP against the web origin, generates keys and signs assertions.
public struct BrowserPasskeyRequest: Sendable {
    let origin: String
    let json: String
    private let unverifiedJSON: String
    public let creating: Bool
    public let verification: PasskeyVerification
    public let rpID: String
    public let username: String
    let userHandle: Data
    let credentialIDs: [Data]

    /// Why a request is refused, in WebAuthn's own words. Conn reports it to the page;
    /// the Chrome path treats every case alike.
    public enum Rejection: String, Error, Sendable {
        case security = "SecurityError"
        case unsupported = "NotSupportedError"
    }

    public init(url: String, json: String, creating: Bool) throws {
        // The origin comes only from the page URL, never from the options.
        guard let page = URLComponents(string: url),
              page.scheme == "https", let host = page.host, !host.isEmpty, page.user == nil, page.password == nil else {
            throw Rejection.security
        }
        guard json.utf8.count <= 12_000,
              let object = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any],
              let key = object["publicKey"] as? [String: Any],
              let challenge = key["challenge"] as? String,
              let bytes = Self.decode(challenge), (16...1024).contains(bytes.count) else {
            throw Rejection.unsupported
        }
        var origin = URLComponents(); origin.scheme = "https"; origin.host = host; origin.port = page.port
        self.origin = origin.string!; self.json = json; self.creating = creating
        let rp = creating ? (key["rp"] as? [String: Any])?["id"] as? String : key["rpId"] as? String
        rpID = rp ?? host
        guard WebsiteIconDomain.isValid(rpID), host == rpID || host.hasSuffix("." + rpID),
              PublicSuffix.baseDomain(rpID) != nil,
              PublicSuffix.baseDomain(host) == PublicSuffix.baseDomain(rpID) else {
            throw Rejection.security
        }
        guard key["extensions"] == nil || ((key["extensions"] as? [String: Any])?.keys.allSatisfy { $0 == "credProps" } == true),
              (key["attestation"] as? String ?? "none") == "none" else {
            throw Rejection.unsupported
        }
        let selection = key["authenticatorSelection"] as? [String: Any]
        let preference = creating ? selection?["userVerification"] : key["userVerification"]
        guard !creating || key["authenticatorSelection"] == nil || selection != nil,
              preference == nil || preference is String,
              let verification = PasskeyVerification(rawValue: preference as? String ?? "preferred") else {
            throw Rejection.unsupported
        }
        self.verification = verification
        // The SDK web client treats "preferred" as a demand for UV even
        // when isVerificationEnabled() is false. Resolve this optional choice
        // before calling it. Never change a required request or any signed bytes.
        if verification == .preferred {
            var options = object, publicKey = key
            if creating {
                var criteria = selection ?? [:]
                criteria["userVerification"] = "discouraged"
                publicKey["authenticatorSelection"] = criteria
            } else {
                publicKey["userVerification"] = "discouraged"
            }
            options["publicKey"] = publicKey
            unverifiedJSON = try Self.wire(options)
        } else {
            unverifiedJSON = json
        }
        let list = key[creating ? "excludeCredentials" : "allowCredentials"] as? [[String: Any]] ?? []
        guard list.count <= 64 else { throw VaultError.message("Too many passkeys requested.") }
        credentialIDs = try list.map {
            guard $0["type"] as? String == "public-key", let value = $0["id"] as? String,
                  let data = Self.decode(value), (1...1024).contains(data.count) else {
                throw VaultError.message("Invalid passkey identifier.")
            }
            return data
        }
        if creating {
            guard let user = key["user"] as? [String: Any], let name = user["name"] as? String,
                  name.utf8.count <= 256, let id = user["id"] as? String, let handle = Self.decode(id),
                  (1...64).contains(handle.count),
                  let algorithms = key["pubKeyCredParams"] as? [[String: Any]],
                  algorithms.contains(where: { $0["alg"] as? Int == -7 && $0["type"] as? String == "public-key" }) else {
                throw VaultError.message("This website requests an unsupported passkey type.")
            }
            username = name; userHandle = handle
        } else { username = ""; userHandle = Data() }
    }

    var selection: PasskeyRequest { PasskeyRequest(rpID: rpID, clientDataHash: Data(), allowedIDs: creating ? [] : credentialIDs) }
    public var registration: PasskeyRegistrationRequest {
        PasskeyRegistrationRequest(rpID: rpID, userName: username, userHandle: userHandle,
            clientDataHash: Data(), algorithms: [-7], excludedIDs: credentialIDs)
    }
    public static func encode(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    static func decode(_ value: String) -> Data? {
        guard value.utf8.count <= 4096, value.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }) else { return nil }
        return Data(base64Encoded: value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/") + String(repeating: "=", count: (4 - value.count % 4) % 4))
    }
    private static func wire(_ object: [String: Any]) throws -> String {
        String(decoding: try JSONSerialization.data(withJSONObject: object), as: UTF8.self)
    }
    public func prepare(client: Client, existing: [VaultPasskey], target: PasskeySaveTarget? = nil, freshlyVerified: Bool, authorized: @escaping @Sendable () async -> Bool) async throws -> PreparedPasskey {
        guard creating, verification != .required || freshlyVerified, await authorized() else { throw VaultError.message("Vault locked.") }
        let destination = try await PasskeyRegistration.preparedTarget(target, client: client)
        let view = try await PasskeyRegistration.creationView(client: client, request: registration, existing: existing, target: destination)
        let callbacks = RegistrationCallbacks(view: view, existing: existing, freshlyVerified: freshlyVerified, authorized: authorized)
        let result = try await client.platform().fido2().client(userInterface: callbacks, credentialStore: callbacks)
            .register(origin: .web(origin), request: freshlyVerified ? json : unverifiedJSON, clientData: .webDefault)
        guard await authorized(), let encrypted = await callbacks.staged() else { throw VaultError.message("Vault locked.") }
        let payload = try await PasskeyRegistration.payload(encrypted, target: destination, client: client)
        try await PasskeyRegistration.verify(raw: payload, client: client, request: registration, credentialID: result.rawId, preservesLogin: target != nil)
        let r = result.response
        let response = try Self.wire(["id": result.id, "rawId": Self.encode(result.rawId), "type": "public-key",
            "authenticatorAttachment": result.authenticatorAttachment ?? "platform",
            "clientExtensionResults": ["credProps": ["rk": true]],
            "response": ["clientDataJSON": Self.encode(r.clientDataJson), "attestationObject": Self.encode(r.attestationObject),
                "authenticatorData": Self.encode(r.authenticatorData), "publicKey": r.publicKey.map(Self.encode) ?? NSNull() as Any,
                "publicKeyAlgorithm": r.publicKeyAlgorithm, "transports": r.transports ?? ["internal"]]])
        return PreparedPasskey(result: MakeCredentialResult(authenticatorData: r.authenticatorData,
            attestationObject: r.attestationObject, credentialId: result.rawId, extensions: MakeCredentialExtensionsOutput(prf: nil)),
            payload: payload, webResponse: response)
    }
    func assert(client: Client, selected: VaultPasskey, freshlyVerified: Bool, authorized: @escaping @Sendable () async -> Bool) async throws -> String {
        guard !creating, verification != .required || freshlyVerified, selected.matches(selection), await authorized() else { throw VaultError.message("Passkey does not match this website.") }
        let callbacks = PasskeyCallbacks(selected: selected, freshlyVerified: freshlyVerified, stillAuthorized: authorized)
        let result = try await client.platform().fido2().client(userInterface: callbacks, credentialStore: callbacks)
            .authenticate(origin: .web(origin), request: freshlyVerified ? json : unverifiedJSON, clientData: .webDefault)
        guard await authorized(), result.rawId == selected.info.credentialId,
              result.response.userHandle == selected.info.userHandle else { throw VaultError.message("Passkey selection changed.") }
        let r = result.response
        return try Self.wire(["id": result.id, "rawId": Self.encode(result.rawId), "type": "public-key",
            "authenticatorAttachment": result.authenticatorAttachment ?? "platform", "clientExtensionResults": [:],
            "response": ["clientDataJSON": Self.encode(r.clientDataJson), "authenticatorData": Self.encode(r.authenticatorData),
                "signature": Self.encode(r.signature), "userHandle": Self.encode(r.userHandle)]])
    }
}
#endif
