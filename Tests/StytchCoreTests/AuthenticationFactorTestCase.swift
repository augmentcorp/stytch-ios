import XCTest
@testable import StytchCore

final class AuthenticationFactorTestCase: XCTestCase {
    private func authenticationFactor(lastAuthenticatedSecondsAgo: TimeInterval) -> AuthenticationFactor {
        AuthenticationFactor(
            rawData: ["type": "magic_link"],
            kind: .magicLink,
            lastAuthenticatedAt: Date().addingTimeInterval(-lastAuthenticatedSecondsAgo)
        )
    }

    func testIsStaleForTimeIntervalWhenAuthenticatedLongerAgoThanInterval() {
        let authenticationFactor = authenticationFactor(lastAuthenticatedSecondsAgo: 120)
        XCTAssertTrue(authenticationFactor.isStale(forTimeInterval: 60))
    }

    func testIsNotStaleForTimeIntervalWhenAuthenticatedMoreRecentlyThanInterval() {
        let authenticationFactor = authenticationFactor(lastAuthenticatedSecondsAgo: 30)
        XCTAssertFalse(authenticationFactor.isStale(forTimeInterval: 60))
    }

    func testIsNotStaleForZeroTimeIntervalWhenAuthenticatedInTheFuture() {
        let authenticationFactor = authenticationFactor(lastAuthenticatedSecondsAgo: -30)
        XCTAssertFalse(authenticationFactor.isStale(forTimeInterval: 0))
    }

    func testIsStaleForStytchWhenAuthenticatedMoreThanOneHourAgo() {
        let authenticationFactor = authenticationFactor(lastAuthenticatedSecondsAgo: 60 * 60 + 60)
        XCTAssertTrue(authenticationFactor.isStaleForStytch)
    }

    func testIsNotStaleForStytchWhenAuthenticatedLessThanOneHourAgo() {
        let authenticationFactor = authenticationFactor(lastAuthenticatedSecondsAgo: 60 * 60 - 60)
        XCTAssertFalse(authenticationFactor.isStaleForStytch)
    }

    // MARK: - Decoding

    private func decodeAuthenticationFactor(json: String) throws -> AuthenticationFactor {
        try Current.jsonDecoder.decode(AuthenticationFactor.self, from: Data(json.utf8))
    }

    func testDecodingMapsKnownKindAndLastAuthenticatedAt() throws {
        let authenticationFactor = try decodeAuthenticationFactor(
            json: """
            {"type": "magic_link", "delivery_method": "email", "last_authenticated_at": "2024-01-01T00:00:00Z"}
            """
        )
        XCTAssertEqual(authenticationFactor.kind, .magicLink)
        XCTAssertEqual(authenticationFactor.lastAuthenticatedAt, Date(timeIntervalSince1970: 1_704_067_200))
        XCTAssertEqual(authenticationFactor.deliveryMethod, "email")
    }

    func testDecodingUnrecognizedKindFallsBackToUnknownAndKeepsRawString() throws {
        let authenticationFactor = try decodeAuthenticationFactor(
            json: """
            {"type": "some_future_factor", "last_authenticated_at": "2024-01-01T00:00:00Z"}
            """
        )
        XCTAssertEqual(authenticationFactor.kind, .unknown("some_future_factor"))
        XCTAssertEqual(authenticationFactor.rawData["type"].stringValue, "some_future_factor")
    }

    func testDecodingFailsWhenLastAuthenticatedAtIsMissing() {
        XCTAssertThrowsError(try decodeAuthenticationFactor(json: #"{"type": "otp"}"#))
    }

    func testEncodeRoundTripPreservesRawData() throws {
        let authenticationFactor = try decodeAuthenticationFactor(
            json: """
            {"type": "otp", "delivery_method": "sms", "last_authenticated_at": "2024-01-01T00:00:00Z"}
            """
        )
        let encodedData = try Current.jsonEncoder.encode(authenticationFactor)
        let decodedAuthenticationFactor = try Current.jsonDecoder.decode(AuthenticationFactor.self, from: encodedData)
        XCTAssertEqual(decodedAuthenticationFactor, authenticationFactor)
    }

    // MARK: - Accessors

    func testEmailAddressReadsFromEmailFactor() {
        let authenticationFactor = AuthenticationFactor(
            rawData: ["type": "magic_link", "email_factor": ["email_address": "test@example.com"]],
            kind: .magicLink,
            lastAuthenticatedAt: Date()
        )
        XCTAssertEqual(authenticationFactor.emailAddress, "test@example.com")
    }

    func testPhoneNumberReadsFromPhoneFactor() {
        let authenticationFactor = AuthenticationFactor(
            rawData: ["type": "otp", "phone_factor": ["phone_number": "+15555550100"]],
            kind: .otp,
            lastAuthenticatedAt: Date()
        )
        XCTAssertEqual(authenticationFactor.phoneNumber, "+15555550100")
    }

    // MARK: - Equatable

    func testEqualityComparesRawDataKindAndLastAuthenticatedAt() {
        let lastAuthenticatedAt = Date(timeIntervalSince1970: 1_000)
        let authenticationFactor = AuthenticationFactor(rawData: ["type": "otp"], kind: .otp, lastAuthenticatedAt: lastAuthenticatedAt)
        let identicalAuthenticationFactor = AuthenticationFactor(rawData: ["type": "otp"], kind: .otp, lastAuthenticatedAt: lastAuthenticatedAt)
        let differentKindAuthenticationFactor = AuthenticationFactor(rawData: ["type": "otp"], kind: .password, lastAuthenticatedAt: lastAuthenticatedAt)
        let differentDateAuthenticationFactor = AuthenticationFactor(rawData: ["type": "otp"], kind: .otp, lastAuthenticatedAt: lastAuthenticatedAt.addingTimeInterval(1))
        XCTAssertEqual(authenticationFactor, identicalAuthenticationFactor)
        XCTAssertNotEqual(authenticationFactor, differentKindAuthenticationFactor)
        XCTAssertNotEqual(authenticationFactor, differentDateAuthenticationFactor)
    }
}
