import Foundation
import Testing
@testable import SwiftRTC

@Test func opusREDEncodesAndDecodesRFC2198Headers() throws {
    let previous = Data([0xf8,0xaa,0xbb]), primary = Data([0xf8,0xcc])
    let wire = try #require(OpusRED.encode(primary: primary, previous: previous, offset: 960, opusPT: 111, budget: 100))
    #expect(wire == Data([0xef, 0x0f, 0x00, 0x03, 0x6f, 0xf8, 0xaa, 0xbb, 0xf8, 0xcc]))
    #expect(OpusRED.decode(wire, opusPT: 111) == .init(primary: primary, previous: previous, timestampOffset: 960))
    #expect(OpusRED.decode(Data([111, 0xf8, 0xcc]), opusPT: 111)?.primary == primary)
    for bad in [Data(), Data([111]), Data([0xef, 0x0f, 0, 3, 111, 0xf8]), Data([0xef, 0x0f, 0, 1, 0xef, 0, 0]), Data([0xef, 0, 0, 1, 111, 1, 2])] {
        #expect(OpusRED.decode(bad, opusPT: 111) == nil)
    }
    #expect(OpusRED.encode(primary: primary, previous: previous, offset: 16384, opusPT: 111, budget: 100) == nil)
    #expect(OpusRED.encode(primary: primary, previous: previous, offset: 960, opusPT: 111, budget: 9) == nil)
}
@Test func opusREDIsOnlyNegotiatedWithMatchingMapping() throws {
    let offer = try RTCSDP.offer(ufrag: "remote12", password: String(repeating: "p", count: 24), fingerprint: Data(repeating: 0xaa, count: 32), ssrc: 123)
    let answer = offer.replacingOccurrences(of: "a=setup:actpass", with: "a=setup:passive") + "a=candidate:1 1 UDP 1234 127.0.0.1 18776 typ host\r\n"
    #expect(try RTCSDP(answer: answer).audioREDPayloadType == 97)
    let plain = answer.replacingOccurrences(of: "111 97\r\n", with: "111\r\n").replacingOccurrences(of: "a=rtpmap:97 red/48000/2\r\n", with: "").replacingOccurrences(of: "a=fmtp:97 111/111\r\n", with: "")
    #expect(try RTCSDP(answer: plain).audioREDPayloadType == nil)
    #expect(throws: SwiftRTCError.self) { try RTCSDP(answer: answer.replacingOccurrences(of: "97 111/111", with: "97 111/0")) }
}

@Test func opusREDDoesNotCarryPresentationSoundAcrossAnAudioSourceChange() throws {
    var history = OpusRED.SenderHistory()
    let originalShare = UUID(), reopenedShare = UUID()
    let previousSound = Data([0xf8, 0xab]), newSound = Data([0xf8, 0xbc]), mic = Data([0xf8, 0xcd])
    let first = history.encode(previousSound, timestamp: 0, sourceID: originalShare, enabled: false, opusPT: 111, budget: 100)
    #expect(first == nil)
    let redundant = history.encode(newSound, timestamp: 960, sourceID: originalShare, enabled: true, opusPT: 111, budget: 100)
    let sameShare = try #require(redundant)
    #expect(OpusRED.decode(sameShare, opusPT: 111)?.previous == previousSound)
    let stopped = history.encode(mic, timestamp: 1_920, sourceID: nil, enabled: true, opusPT: 111, budget: 100)
    #expect(stopped == nil)
    let restarted = history.encode(newSound, timestamp: 2_880, sourceID: reopenedShare, enabled: true, opusPT: 111, budget: 100)
    #expect(restarted == nil)
}
