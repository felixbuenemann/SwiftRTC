import Foundation
import Testing
@testable import SwiftRTC

private func answerFor(_ offer: String, profile: String) -> String {
    offer.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive")
        .replacingOccurrences(of: "profile-level-id=64001f", with: "profile-level-id=\(profile)")
        + "a=candidate:1 1 UDP 1234 127.0.0.1 18776 typ host\r\n"
}
@Test func highReceiveOfferAllowsNegotiatedBaselineOrHighSender() throws {
    let session = try NativeRTCSession(configuration: .init(dataChannelEnabled: false, receiveVideoRTX: true, h264Profile: .high))
    let offer = try session.makeOffer()
    #expect(offer.contains("profile-level-id=64001f;packetization-mode=1;level-asymmetry-allowed=1;max-fs=8160;max-mbps=244800"))
    #expect(offer.contains("a=fmtp:99 apt=107"))
    _ = try session.applyAnswer(answerFor(offer, profile: "42c01e"))
    #expect(session.negotiatedVideo?.sendProfileLevelID == "42c01e")
    let highSession = try NativeRTCSession(configuration: .init(dataChannelEnabled: false, h264Profile: .high))
    let highOffer = try highSession.makeOffer()
    _ = try highSession.applyAnswer(answerFor(highOffer, profile: "64001f"))
    #expect(highSession.negotiatedVideo?.sendProfileLevelID == "64001f")
    let baselineSession = try NativeRTCSession(configuration: .init(dataChannelEnabled: false))
    let baselineOffer = try baselineSession.makeOffer()
    #expect(baselineOffer.contains("profile-level-id=42e01f"))
    let unsupported = baselineOffer.replacingOccurrences(of: "profile-level-id=42e01f", with: "profile-level-id=64001f")
    #expect(throws: SwiftRTCError.self) { try baselineSession.applyAnswer(answerFor(unsupported, profile: "64001f")) }
    let wrong = try NativeRTCSession(configuration: .init(dataChannelEnabled: false, h264Profile: .high))
    let wrongOffer = try wrong.makeOffer()
    #expect(throws: SwiftRTCError.self) { try wrong.applyAnswer(answerFor(wrongOffer, profile: "4d001f")) }
}
