// Public test vectors from bitwarden/sdk-internal@7d5b101, GPL-3.0.
// These are test credentials, never a user vault.
import Foundation
let TEST_EMAIL = "test@bitwarden.com"
let TEST_PASSWORD = "asdfasdfasdf"
let TEST_PIN = "1234"

let PRIVATE_KEY =
    "2.kmLY8NJVuiKBFJtNd/ZFpA==|qOodlRXER+9ogCe3yOibRHmUcSNvjSKhdDuztLlucs10jLiNoVVVAc+9KfNErLSpx5wmUF1hBOJM8zwVPjgQTrmnNf/wuDpwiaCxNYb/0v4FygPy7ccAHK94xP1lfqq7U9+tv+/yiZSwgcT+xF0wFpoxQeNdNRFzPTuD9o4134n8bzacD9DV/WjcrXfRjbBCzzuUGj1e78+A7BWN7/5IWLz87KWk8G7O/W4+8PtEzlwkru6Wd1xO19GYU18oArCWCNoegSmcGn7w7NDEXlwD403oY8Oa7ylnbqGE28PVJx+HLPNIdSC6YKXeIOMnVs7Mctd/wXC93zGxAWD6ooTCzHSPVV50zKJmWIG2cVVUS7j35H3rGDtUHLI+ASXMEux9REZB8CdVOZMzp2wYeiOpggebJy6MKOZqPT1R3X0fqF2dHtRFPXrNsVr1Qt6bS9qTyO4ag1/BCvXF3P1uJEsI812BFAne3cYHy5bIOxuozPfipJrTb5WH35bxhElqwT3y/o/6JWOGg3HLDun31YmiZ2HScAsUAcEkA4hhoTNnqy4O2s3yVbCcR7jF7NLsbQc0MDTbnjxTdI4VnqUIn8s2c9hIJy/j80pmO9Bjxp+LQ9a2hUkfHgFhgHxZUVaeGVth8zG2kkgGdrp5VHhxMVFfvB26Ka6q6qE/UcS2lONSv+4T8niVRJz57qwctj8MNOkA3PTEfe/DP/LKMefke31YfT0xogHsLhDkx+mS8FCc01HReTjKLktk/Jh9mXwC5oKwueWWwlxI935ecn+3I2kAuOfMsgPLkoEBlwgiREC1pM7VVX1x8WmzIQVQTHd4iwnX96QewYckGRfNYWz/zwvWnjWlfcg8kRSe+68EHOGeRtC5r27fWLqRc0HNcjwpgHkI/b6czerCe8+07TWql4keJxJxhBYj3iOH7r9ZS8ck51XnOb8tGL1isimAJXodYGzakwktqHAD7MZhS+P02O+6jrg7d+yPC2ZCuS/3TOplYOCHQIhnZtR87PXTUwr83zfOwAwCyv6KP84JUQ45+DItrXLap7nOVZKQ5QxYIlbThAO6eima6Zu5XHfqGPMNWv0bLf5+vAjIa5np5DJrSwz9no/hj6CUh0iyI+SJq4RGI60lKtypMvF6MR3nHLEHOycRUQbZIyTHWl4QQLdHzuwN9lv10ouTEvNr6sFflAX2yb6w3hlCo7oBytH3rJekjb3IIOzBpeTPIejxzVlh0N9OT5MZdh4sNKYHUoWJ8mnfjdM+L4j5Q2Kgk/XiGDgEebkUxiEOQUdVpePF5uSCE+TPav/9FIRGXGiFn6NJMaU7aBsDTFBLloffFLYDpd8/bTwoSvifkj7buwLYM+h/qcnfdy5FWau1cKav+Blq/ZC0qBpo658RTC8ZtseAFDgXoQZuksM10hpP9bzD04Bx30xTGX81QbaSTNwSEEVrOtIhbDrj9OI43KH4O6zLzK+t30QxAv5zjk10RZ4+5SAdYndIlld9Y62opCfPDzRy3ubdve4ZEchpIKWTQvIxq3T5ogOhGaWBVYnkMtM2GVqvWV//46gET5SH/MdcwhACUcZ9kCpMnWH9CyyUwYvTT3UlNyV+DlS27LMPvaw7tx7qa+GfNCoCBd8S4esZpQYK/WReiS8=|pc7qpD42wxyXemdNPuwxbh8iIaryrBPu8f/DGwYdHTw="

let MASTER_KEY_WRAPPED_USER_KEY =
    "2.u2HDQ/nH2J7f5tYHctZx6Q==|NnUKODz8TPycWJA5svexe1wJIz2VexvLbZh2RDfhj5VI3wP8ZkR0Vicvdv7oJRyLI1GyaZDBCf9CTBunRTYUk39DbZl42Rb+Xmzds02EQhc=|rwuo5wgqvTJf3rgwOUfabUyzqhguMYb3sGBjOYqjevc="


// Public test-only DER fixture from bitwarden-fido/src/authenticator.rs (GPL-3.0).
let PUBLIC_PASSKEY_TEST_KEY = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgBnZeheB_70OqF-B614VjAYBwjGxhQ33Dseb5CSTrH_WhRANCAAQ1mlLzgkRmXz_ixAscFjTFYAc6Jf5-f3_a1Bw2kADusY6Ss6yRf7GMpIXnAwfR9VvTe8NWEd-8epdwMks8hAVx"

// Ordinary fixture sessions must never coordinate with the installed app's cache,
// pending edits, recovery marker or refresh token. Tests for those stores inject
// their own temporary directories explicitly.
import XCTest
import os
@testable import VaultCore

// Make just the marker lookup fail while the cache, epoch and locks stay readable.
struct RecoveryProbe {
    let denied = OSAllocatedUnfairLock(initialState: false)
    func observing(_ recovery: VaultWriteRecovery) -> VaultWriteRecovery {
        var observed = recovery
        observed.inspectMarker = { url in
            if denied.withLock({ $0 }) { throw CocoaError(.fileReadNoPermission) }
            return try recovery.inspectMarker(url)
        }
        return observed
    }
}

extension XCTestCase {
    @MainActor func isolatedVaultSession() -> VaultSession {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("vault-test-\(UUID().uuidString)")
        do { try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true) }
        catch { fatalError("Could not create fixture storage: \(error)") }
        addTeardownBlock { try FileManager.default.removeItem(at: directory) }
        return VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: VaultWriteRecovery(directory: directory),
            loadCache: { nil }, persistCache: { _ in }, refreshToken: { nil }, localPreferences: nil)
    }
}

// URLProtocol is owned by URLSession across delegate queues. Keep its reference
// transferable while the fixture handler and callbacks stay on the main actor.
// This explicit box also avoids Swift 6's inconsistent region inference for a
// private URLProtocol subclass compiled in different primary-file batches.
struct FixtureProtocolReference<T: URLProtocol>: @unchecked Sendable {
    let value: T
}
